"""Step 2: Verify schemas, blobs, hash chain, TLS chains (PolicyBuilder), and .tsr (OpenSSL)."""

from __future__ import annotations

import email.utils
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from pathlib import Path

from asn1crypto import tsp, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID
from cryptography.x509.verification import DNSName, PolicyBuilder, Store
from jsonschema import Draft202012Validator, ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_DIR = REPO_ROOT / "archive"
BLOBS_DIR = ARCHIVE_DIR / "blobs"
CERTS_DIR = ARCHIVE_DIR / "certs"
CHECKS_DIR = ARCHIVE_DIR / "checks"
SCHEMAS_DIR = REPO_ROOT / "schemas"

TARGET_HOST = "sessionserver.mojang.com"
TARGET_URL = f"https://{TARGET_HOST}/blockedservers"
MIN_CHAIN_LENGTH = 2
TIME_TOLERANCE = timedelta(minutes=5)
WINDOWS_GIT_OPENSSL = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")

SUPPORTED_CHECK_SCHEMAS: dict[int, Path] = {
    1: SCHEMAS_DIR / "check.v1.schema.json",
}
SUPPORTED_CERT_CHAIN_SCHEMAS: dict[int, Path] = {
    1: SCHEMAS_DIR / "cert-chain.v1.schema.json",
}


def find_openssl_bin() -> str:
    """Locate the `openssl` executable on PATH or Git for Windows fallback."""
    if (found := shutil.which("openssl")) is not None:
        return found
    if WINDOWS_GIT_OPENSSL.exists():
        return str(WINDOWS_GIT_OPENSSL)
    raise RuntimeError("OpenSSL binary not found on PATH; required for `openssl ts -verify`.")


def no_duplicate_keys_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject JSON objects containing duplicate keys."""
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def load_validators(schema_map: dict[int, Path]) -> dict[int, Draft202012Validator]:
    """Load Draft 2020-12 validators with format checking enabled."""
    validators: dict[int, Draft202012Validator] = {}
    for version, path in schema_map.items():
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validators[version] = Draft202012Validator(
            schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        )
    return validators


def validate_versioned_schema(
    data: dict, json_path: Path, validators: dict[int, Draft202012Validator]
) -> None:
    """Validate `data` against the schema matching `data['schema_version']`."""
    version = data.get("schema_version")
    if version not in validators:
        raise ValueError(
            f"Unsupported schema_version {version!r} in {json_path.relative_to(REPO_ROOT)}"
        )
    try:
        validators[version].validate(data)
    except ValidationError as exc:
        raise ValueError(
            f"Schema validation failed in {json_path.relative_to(REPO_ROOT)}: {exc.message}"
        ) from exc


def parse_utc_iso(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp ending in `Z`."""
    if not value.endswith("Z"):
        raise ValueError(f"Expected UTC timestamp ending in Z, got {value!r}")
    return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)


def load_certs() -> tuple[dict[str, tuple[bytes, x509.Certificate]], list[str]]:
    """Load all `.der` certificates and verify their SHA-256 filenames."""
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]] = {}
    errors: list[str] = []
    if not CERTS_DIR.exists():
        return certs_by_fp, errors

    for der_path in sorted(CERTS_DIR.glob("*.der")):
        try:
            raw = der_path.read_bytes()
            fp = hashlib.sha256(raw).hexdigest()
            if der_path.stem != fp:
                errors.append(f"Cert filename mismatch: {der_path.name} != {fp}.der")
                continue
            certs_by_fp[fp] = (raw, x509.load_der_x509_certificate(raw))
        except Exception as exc:  # noqa: BLE001 - collect corrupt cert errors
            errors.append(f"Invalid certificate {der_path.name}: {exc or type(exc).__name__}")
    return certs_by_fp, errors


def load_chains(
    chain_validators: dict[int, Draft202012Validator],
) -> tuple[dict[str, list[str]], list[str]]:
    """Load and schema-validate all `*.chain.json` files."""
    chains_by_leaf: dict[str, list[str]] = {}
    errors: list[str] = []
    if not CERTS_DIR.exists():
        return chains_by_leaf, errors

    for chain_path in sorted(CERTS_DIR.glob("*.chain.json")):
        try:
            leaf_fp = chain_path.name[: -len(".chain.json")]
            data = json.loads(
                chain_path.read_text(encoding="utf-8"),
                object_pairs_hook=no_duplicate_keys_hook,
            )
            validate_versioned_schema(data, chain_path, chain_validators)
            chains_by_leaf[leaf_fp] = data["chain"]
        except Exception as exc:  # noqa: BLE001 - collect corrupt chain errors
            errors.append(f"Invalid chain file {chain_path.name}: {exc or type(exc).__name__}")
    return chains_by_leaf, errors


def _verify_x509_self_signature(root: x509.Certificate) -> None:
    """Verify `root`'s cryptographic self-signature."""
    pub_key = root.public_key()
    sig_hash = root.signature_hash_algorithm
    if isinstance(pub_key, rsa.RSAPublicKey):
        if sig_hash is None:
            raise ValueError("RSA root certificate missing signature hash algorithm")
        pub_key.verify(root.signature, root.tbs_certificate_bytes, padding.PKCS1v15(), sig_hash)
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        if sig_hash is None:
            raise ValueError("ECDSA root certificate missing signature hash algorithm")
        pub_key.verify(root.signature, root.tbs_certificate_bytes, ec.ECDSA(sig_hash))
    elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pub_key.verify(root.signature, root.tbs_certificate_bytes)
    else:
        raise ValueError(f"Unsupported root public key type: {type(pub_key).__name__}")


def _validate_root_ca(root: x509.Certificate, root_fp: str) -> None:
    """Ensure `root` is a valid self-signed CA certificate."""
    if root.issuer != root.subject:
        raise ValueError(f"Root cert {root_fp} is not self-issued")
    bc = root.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    if not bc.ca:
        raise ValueError(f"Root cert {root_fp} does not have BasicConstraints CA=True")
    ku = root.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    if not ku.key_cert_sign:
        raise ValueError(f"Root cert {root_fp} does not have KeyUsage keyCertSign=True")
    _verify_x509_self_signature(root)


def _load_validated_chain(
    leaf_fp: str,
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
    chains_by_leaf: dict[str, list[str]],
) -> tuple[list[str], list[x509.Certificate]]:
    """Validate chain list structure and root CA properties; return `(fps, certs)`."""
    if leaf_fp not in certs_by_fp:
        raise ValueError(f"Missing certificate {leaf_fp}.der")
    if leaf_fp not in chains_by_leaf:
        raise ValueError(f"Missing chain file {leaf_fp}.chain.json")

    chain_fps = chains_by_leaf[leaf_fp]
    if len(chain_fps) < MIN_CHAIN_LENGTH:
        raise ValueError(f"Chain for {leaf_fp} must include at least root and leaf")
    if len(set(chain_fps)) != len(chain_fps):
        raise ValueError(f"Chain for {leaf_fp} contains duplicate certificates")
    if chain_fps[-1] != leaf_fp:
        raise ValueError(f"Chain for {leaf_fp} must end with leaf {leaf_fp}")

    certs: list[x509.Certificate] = []
    for fp in chain_fps:
        if fp not in certs_by_fp:
            raise ValueError(f"Missing chain cert {fp}.der referenced by {leaf_fp}.chain.json")
        certs.append(certs_by_fp[fp][1])

    _validate_root_ca(certs[0], chain_fps[0])
    return chain_fps, certs


def verify_tls_chain(
    leaf_fp: str,
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
    chains_by_leaf: dict[str, list[str]],
    at_time: datetime,
) -> set[str]:
    """Verify Mojang TLS certificate chain via `PolicyBuilder` and return verified fingerprints."""
    chain_fps, certs = _load_validated_chain(leaf_fp, certs_by_fp, chains_by_leaf)
    root, intermediates, leaf = certs[0], certs[1:-1], certs[-1]

    verified_certs = PolicyBuilder().store(Store([root])).time(at_time).build_server_verifier(
        DNSName(TARGET_HOST)
    ).verify(leaf, intermediates)

    if len(verified_certs) != len(certs):
        raise ValueError(
            f"TLS chain {leaf_fp}.chain.json contains {len(certs)} certs, "
            f"but PolicyBuilder verified {len(verified_certs)}"
        )

    eku = leaf.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
    if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
        raise ValueError(f"Leaf cert {leaf_fp} missing serverAuth EKU")
    return set(chain_fps)


def _extract_tsr_metadata(tsr_bytes: bytes) -> tuple[datetime, object]:
    """Extract UTC `genTime` and CMS `SignerIdentifier` from a `.tsr` using `asn1crypto`."""
    resp = tsp.TimeStampResp.load(tsr_bytes, strict=True)
    token = resp["time_stamp_token"]
    if token.native is None or token["content_type"].native != "signed_data":
        raise ValueError("TimeStampToken missing or not SignedData")

    sd = token["content"]
    encap = sd["encap_content_info"]
    if encap["content_type"].native != "tst_info" or encap["content"].native is None:
        raise ValueError("encapContentInfo missing or not TSTInfo")

    raw_gen_time: datetime = encap["content"].parsed["gen_time"].native
    if raw_gen_time.tzinfo is None:
        raise ValueError("TSTInfo genTime missing timezone")

    signer_infos = sd["signer_infos"]
    if len(signer_infos) != 1:
        raise ValueError(f"Expected 1 SignerInfo in TimeStampToken, found {len(signer_infos)}")
    return raw_gen_time.astimezone(timezone.utc), signer_infos[0]["sid"]


def _cert_matches_sid(cert_der: bytes, sid) -> bool:
    """Match an X.509 DER certificate against a CMS `SignerIdentifier`."""
    cert = asn1_x509.Certificate.load(cert_der)
    if sid.name == "issuer_and_serial_number":
        ias = sid.chosen
        return cert.issuer.dump() == ias["issuer"].dump() and cert.serial_number == ias["serial_number"].native
    if sid.name == "subject_key_identifier":
        return cert.key_identifier is not None and cert.key_identifier == sid.chosen.native
    return False


def _prepare_tsa_pem_files(
    tsa_leaf_fp: str,
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
    chains_by_leaf: dict[str, list[str]],
    tmp_dir: Path,
    pem_cache: dict[str, tuple[Path, Path]],
) -> tuple[Path, Path]:
    """Write cached `(untrusted_pem, root_pem)` files for `openssl ts -verify`."""
    _, certs = _load_validated_chain(tsa_leaf_fp, certs_by_fp, chains_by_leaf)
    if tsa_leaf_fp not in pem_cache:
        root_path = tmp_dir / f"{tsa_leaf_fp}.root.pem"
        untrusted_path = tmp_dir / f"{tsa_leaf_fp}.untrusted.pem"
        root_path.write_bytes(certs[0].public_bytes(serialization.Encoding.PEM))
        untrusted_path.write_bytes(
            b"".join(c.public_bytes(serialization.Encoding.PEM) for c in reversed(certs[1:]))
        )
        pem_cache[tsa_leaf_fp] = (untrusted_path, root_path)
    return pem_cache[tsa_leaf_fp]


def verify_tsa_timestamp(
    openssl_bin: str,
    tsr_path: Path,
    json_path: Path,
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
    chains_by_leaf: dict[str, list[str]],
    tmp_dir: Path,
    pem_cache: dict[str, tuple[Path, Path]],
) -> tuple[datetime, str, set[str]]:
    """Verify `.tsr` against `.json` and archived TSA chain via `openssl ts -verify -attime`."""
    gen_time, sid = _extract_tsr_metadata(tsr_path.read_bytes())
    candidates = [
        fp for fp, (raw_cert, _) in sorted(certs_by_fp.items()) if _cert_matches_sid(raw_cert, sid)
    ]
    if not candidates:
        raise ValueError(f"No archived TSA certificate matches SignerInfo.sid in {tsr_path.name}")

    last_err = "unknown error"
    for candidate_fp in candidates:
        try:
            untrusted_path, root_path = _prepare_tsa_pem_files(
                candidate_fp, certs_by_fp, chains_by_leaf, tmp_dir, pem_cache
            )
            proc = subprocess.run(
                [
                    openssl_bin,
                    "ts",
                    "-verify",
                    "-attime",
                    str(int(gen_time.timestamp())),
                    "-data",
                    str(json_path),
                    "-in",
                    str(tsr_path),
                    "-untrusted",
                    str(untrusted_path),
                    "-CAfile",
                    str(root_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return gen_time, candidate_fp, set(chains_by_leaf[candidate_fp])
            last_err = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        except Exception as exc:  # noqa: BLE001 - try next candidate if multiple share SID
            last_err = str(exc) or type(exc).__name__

    raise ValueError(f"openssl ts -verify failed for {tsr_path.name}: {last_err}")


def verify_time_consistency(
    started_at: datetime,
    finished_at: datetime,
    gen_time: datetime,
    http_data: dict | None,
    json_name: str,
) -> list[str]:
    """Check plausibility between local timestamps, TSA genTime, and HTTP Date (+Age)."""
    errors: list[str] = []
    if abs(gen_time - started_at) > TIME_TOLERANCE or abs(gen_time - finished_at) > TIME_TOLERANCE:
        errors.append(
            f"TSA genTime {gen_time.isoformat()} diverges from check window in {json_name}"
        )

    if http_data and http_data.get("headers"):
        date_values = [v for k, v in http_data["headers"] if k.lower() == "date"]
        if date_values:
            srv_date = email.utils.parsedate_to_datetime(date_values[-1])
            if srv_date.tzinfo is None:
                errors.append(f"HTTP Date header missing timezone in {json_name}")
            else:
                age_values = [v for k, v in http_data["headers"] if k.lower() == "age"]
                age_str = age_values[-1].strip() if age_values else "0"
                age_sec = int(age_str) if (age_str.isascii() and age_str.isdigit()) else 0
                adjusted_srv = srv_date.astimezone(timezone.utc) + timedelta(seconds=age_sec)
                if abs(adjusted_srv - started_at) > TIME_TOLERANCE:
                    errors.append(
                        f"HTTP Date (+Age={age_sec}s) {adjusted_srv.isoformat()} diverges from "
                        f"started_at {started_at.isoformat()} in {json_name}"
                    )
    return errors


def verify_payload_blob(data: dict, json_name: str) -> list[str]:
    """Verify blob existence, SHA-256, size_bytes, entry_count, and empty_payload flag."""
    payload = data.get("payload")
    if data["status"] == "error":
        return [f"status=error but payload is not null in {json_name}"] if payload is not None else []
    if payload is None:
        return [f"status=ok but payload=null in {json_name}"]

    errors: list[str] = []
    if data.get("http", {}).get("status") != HTTPStatus.OK:
        errors.append(f"status=ok but http.status != 200 in {json_name}")

    blob_sha = payload["sha256"]
    blob_path = BLOBS_DIR / f"{blob_sha}.txt"
    if not blob_path.exists():
        return [*errors, f"Missing blob {blob_path.relative_to(REPO_ROOT)}"]

    blob_bytes = blob_path.read_bytes()
    if hashlib.sha256(blob_bytes).hexdigest() != blob_sha:
        errors.append(f"Blob SHA-256 mismatch: {blob_path.name}")
    if len(blob_bytes) != payload["size_bytes"]:
        errors.append(f"Blob size_bytes mismatch in {json_name}")
    entry_count = sum(1 for line in blob_bytes.splitlines() if line.strip())
    if entry_count != payload["entry_count"]:
        errors.append(f"Blob entry_count mismatch in {json_name}")

    has_empty_flag = "empty_payload" in data.get("anomalies", [])
    if (len(blob_bytes) == 0) != has_empty_flag:
        errors.append(f"Inconsistent empty_payload anomaly flag in {json_name}")
    return errors


def verify_hash_chain(checks_by_hash: dict[str, tuple[Path, dict]]) -> list[str]:
    """Walk backward from unique tip to genesis to detect forks, cycles, and time reversals."""
    if not checks_by_hash:
        return []

    errors: list[str] = []
    referenced_prevs: set[str] = set()
    for path, data in checks_by_hash.values():
        if (prev_h := data.get("prev_check_sha256")) is not None:
            if prev_h not in checks_by_hash:
                errors.append(f"Broken prev_check_sha256 in {path.relative_to(REPO_ROOT)}: {prev_h}")
            referenced_prevs.add(prev_h)

    tips = [h for h in checks_by_hash if h not in referenced_prevs]
    if len(tips) != 1:
        return [*errors, f"Expected exactly 1 chain tip, found {len(tips)}"]

    visited: set[str] = set()
    current: str | None = tips[0]
    while current is not None:
        if current in visited:
            errors.append(f"Cycle detected in hash chain at {current}")
            break
        visited.add(current)
        path, data = checks_by_hash[current]
        prev_h = data.get("prev_check_sha256")
        if prev_h is not None and prev_h in checks_by_hash:
            _, prev_data = checks_by_hash[prev_h]
            if parse_utc_iso(data["started_at"]) < parse_utc_iso(prev_data["started_at"]):
                errors.append(f"Non-monotonic started_at in {path.relative_to(REPO_ROOT)}")
        current = prev_h if prev_h in checks_by_hash else None

    if len(visited) != len(checks_by_hash):
        errors.append(
            f"Unreachable/disconnected checks in hash chain: visited {len(visited)} of {len(checks_by_hash)}"
        )
    return errors


def verify_check_path_and_format(
    json_path: Path, raw_bytes: bytes, data: dict, started_at: datetime
) -> list[str]:
    """Verify `YYYY/MM/DD/<ISO-timestamp>.json` path and canonical UTF-8 LF JSON formatting."""
    errors: list[str] = []
    expected_rel = (
        CHECKS_DIR
        / f"{started_at:%Y}"
        / f"{started_at:%m}"
        / f"{started_at:%d}"
        / f"{data['started_at'].replace(':', '-')}.json"
    )
    if json_path != expected_rel:
        errors.append(
            f"Check path mismatch: {json_path.relative_to(REPO_ROOT)} != {expected_rel.relative_to(REPO_ROOT)}"
        )

    canonical_bytes = (
        json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    if raw_bytes != canonical_bytes:
        errors.append(f"Non-canonical JSON formatting in {json_path.relative_to(REPO_ROOT)}")
    return errors


def check_orphans(
    referenced_blobs: set[str],
    referenced_chains: set[str],
    referenced_certs: set[str],
    chains_by_leaf: dict[str, list[str]],
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
) -> list[str]:
    """Detect unreferenced blobs, `.chain.json` files, and `.der` certificates."""
    errors: list[str] = []
    if BLOBS_DIR.exists():
        for blob in sorted(BLOBS_DIR.glob("*.txt")):
            if blob.stem not in referenced_blobs:
                errors.append(f"Orphan blob: {blob.relative_to(REPO_ROOT)}")
    for leaf_fp in chains_by_leaf:
        if leaf_fp not in referenced_chains:
            errors.append(f"Orphan chain file: archive/certs/{leaf_fp}.chain.json")
    for fp in certs_by_fp:
        if fp not in referenced_certs:
            errors.append(f"Orphan cert: archive/certs/{fp}.der")
    return errors


def verify_archive() -> list[str]:
    """Run all integrity checks across `archive/` and return a list of error strings."""
    if not ARCHIVE_DIR.exists():
        print("No archive/ directory present yet; nothing to verify.")
        return []

    openssl_bin = find_openssl_bin()
    check_validators = load_validators(SUPPORTED_CHECK_SCHEMAS)
    chain_validators = load_validators(SUPPORTED_CERT_CHAIN_SCHEMAS)

    certs_by_fp, errors = load_certs()
    chains_by_leaf, chain_errors = load_chains(chain_validators)
    errors.extend(chain_errors)

    json_files = sorted(CHECKS_DIR.rglob("*.json")) if CHECKS_DIR.exists() else []
    tsr_files = sorted(CHECKS_DIR.rglob("*.tsr")) if CHECKS_DIR.exists() else []
    expected_tsrs = {Path(f"{p}.tsr") for p in json_files}
    errors.extend(
        f"Orphan .tsr file without matching .json: {tsr.relative_to(REPO_ROOT)}"
        for tsr in tsr_files
        if tsr not in expected_tsrs
    )

    checks_by_hash: dict[str, tuple[Path, dict]] = {}
    referenced_blobs: set[str] = set()
    referenced_chains: set[str] = set()
    referenced_certs: set[str] = set()
    pem_cache: dict[str, tuple[Path, Path]] = {}

    with tempfile.TemporaryDirectory(prefix="blocklist-verify-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        for json_path in json_files:
            try:
                raw_bytes = json_path.read_bytes()
                check_hash = hashlib.sha256(raw_bytes).hexdigest()
                data = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=no_duplicate_keys_hook)
                checks_by_hash[check_hash] = (json_path, data)

                if (payload := data.get("payload")) and isinstance(payload, dict) and "sha256" in payload:
                    referenced_blobs.add(payload["sha256"])
                if (tls := data.get("tls")) and isinstance(tls, dict) and "leaf_cert_sha256" in tls:
                    tls_leaf = tls["leaf_cert_sha256"]
                    referenced_chains.add(tls_leaf)
                    referenced_certs.update(chains_by_leaf.get(tls_leaf, []))

                validate_versioned_schema(data, json_path, check_validators)
                if data["target"] != TARGET_URL:
                    errors.append(f"Unexpected target {data['target']!r} in {json_path.name}")

                started_at = parse_utc_iso(data["started_at"])
                finished_at = parse_utc_iso(data["finished_at"])
                if finished_at < started_at:
                    errors.append(f"finished_at < started_at in {json_path.name}")

                errors.extend(verify_check_path_and_format(json_path, raw_bytes, data, started_at))
                errors.extend(verify_payload_blob(data, json_path.name))

                if tls is not None:
                    try:
                        used_tls = verify_tls_chain(
                            tls["leaf_cert_sha256"], certs_by_fp, chains_by_leaf, started_at
                        )
                        referenced_certs.update(used_tls)
                    except Exception as exc:  # noqa: BLE001 - still verify TSA independently
                        errors.append(f"TLS error in {json_path.name}: {exc or type(exc).__name__}")

                tsr_path = Path(f"{json_path}.tsr")
                if not tsr_path.exists():
                    errors.append(f"Missing .tsr for {json_path.relative_to(REPO_ROOT)}")
                else:
                    gen_time, tsa_leaf_fp, used_tsa = verify_tsa_timestamp(
                        openssl_bin, tsr_path, json_path, certs_by_fp, chains_by_leaf, tmp_dir, pem_cache
                    )
                    referenced_chains.add(tsa_leaf_fp)
                    referenced_certs.update(used_tsa)
                    errors.extend(
                        verify_time_consistency(started_at, finished_at, gen_time, data.get("http"), json_path.name)
                    )
            except Exception as exc:  # noqa: BLE001 - collect all errors
                msg = str(exc) or type(exc).__name__
                errors.append(f"Verification error in {json_path.relative_to(REPO_ROOT)}: {msg}")

    errors.extend(verify_hash_chain(checks_by_hash))
    errors.extend(
        check_orphans(referenced_blobs, referenced_chains, referenced_certs, chains_by_leaf, certs_by_fp)
    )
    return errors


def main() -> int:
    errors = verify_archive()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"Verification FAILED with {len(errors)} error(s).", file=sys.stderr)
        return 1
    print("Verification PASSED: archive is consistent and all signatures are valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
