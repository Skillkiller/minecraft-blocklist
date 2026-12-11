"""Offline integrity, schema, reference, hash-chain, TLS, and RFC 3161 verifier."""

from __future__ import annotations

import email.utils
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID
from cryptography.x509.verification import (
    Criticality,
    DNSName,
    ExtensionPolicy,
    PolicyBuilder,
    Store,
)
from jsonschema import Draft202012Validator, ValidationError

from rfc3161 import (
    HASH_ALG_SHA256,
    cert_fingerprint,
    cert_has_timestamping_eku,
    cert_matches_tsa_sid,
    parse_timestamp_response,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_DIR = REPO_ROOT / "archive"
BLOBS_DIR = ARCHIVE_DIR / "blobs"
CERTS_DIR = ARCHIVE_DIR / "certs"
CHECKS_DIR = ARCHIVE_DIR / "checks"
SCHEMAS_DIR = REPO_ROOT / "schemas"

TARGET_HOST = "sessionserver.mojang.com"
MIN_CHAIN_LENGTH = 2
TIME_TOLERANCE = timedelta(minutes=5)
SIG_ALG_RSASSA_PSS = "rsassa_pss"
SUPPORTED_CMS_DIGEST_ALGORITHMS: dict[str, hashes.HashAlgorithm] = {
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
}
SUPPORTED_CHECK_SCHEMAS: dict[int, Path] = {
    1: SCHEMAS_DIR / "check.v1.schema.json",
}
SUPPORTED_CERT_CHAIN_SCHEMAS: dict[int, Path] = {
    1: SCHEMAS_DIR / "cert-chain.v1.schema.json",
}


def _no_duplicate_keys_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _load_validators(schema_map: dict[int, Path]) -> dict[int, Draft202012Validator]:
    """Load and validate JSON Schema Draft 2020-12 validators for all supported versions."""
    validators: dict[int, Draft202012Validator] = {}
    for version, path in schema_map.items():
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validators[version] = Draft202012Validator(schema)
    return validators


def _validate_versioned_schema(
    data: dict,
    json_path: Path,
    validators: dict[int, Draft202012Validator],
) -> None:
    """Validate `data` against the schema selected by `schema_version`."""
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


def _parse_utc_iso(value: str) -> datetime:
    if not value.endswith("Z"):
        raise ValueError(f"Expected UTC ISO timestamp ending in Z, got {value!r}")
    return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)


def _verify_cms_signature(
    pub_key: object,
    signature: bytes,
    data: bytes,
    sig_alg_name: str,
    digest_alg_name: str,
) -> None:
    hash_alg = SUPPORTED_CMS_DIGEST_ALGORITHMS.get(digest_alg_name)
    if hash_alg is None:
        raise ValueError(f"Unsupported digest algorithm in CMS signature: {digest_alg_name!r}")

    if isinstance(pub_key, rsa.RSAPublicKey):
        if sig_alg_name == SIG_ALG_RSASSA_PSS:
            pub_key.verify(
                signature,
                data,
                padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=padding.PSS.AUTO),
                hash_alg,
            )
        else:
            pub_key.verify(signature, data, padding.PKCS1v15(), hash_alg)
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        pub_key.verify(signature, data, ec.ECDSA(hash_alg))
    else:
        raise ValueError(f"Unsupported public key type: {type(pub_key).__name__}")


def _verify_x509_cert_signature(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    """Verify `cert`'s cryptographic signature using `issuer`'s public key."""
    pub_key = issuer.public_key()
    sig_hash = cert.signature_hash_algorithm
    if isinstance(pub_key, rsa.RSAPublicKey):
        if sig_hash is None:
            raise ValueError("RSA certificate missing signature hash algorithm")
        pub_key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), sig_hash)
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        if sig_hash is None:
            raise ValueError("ECDSA certificate missing signature hash algorithm")
        pub_key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(sig_hash))
    elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pub_key.verify(cert.signature, cert.tbs_certificate_bytes)
    else:
        raise ValueError(f"Unsupported CA public key type: {type(pub_key).__name__}")


def _validate_root_ca(root: x509.Certificate, root_fp: str) -> None:
    """Ensure `root` is a valid self-signed CA certificate."""
    if root.issuer != root.subject:
        raise ValueError(f"Root cert {root_fp} is not self-issued (issuer != subject)")
    try:
        bc = root.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    except x509.ExtensionNotFound as exc:
        raise ValueError(f"Root cert {root_fp} missing BasicConstraints extension") from exc
    if not bc.ca:
        raise ValueError(f"Root cert {root_fp} does not have BasicConstraints CA=True")
    try:
        ku = root.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    except x509.ExtensionNotFound as exc:
        raise ValueError(f"Root cert {root_fp} missing KeyUsage extension") from exc
    if not ku.key_cert_sign:
        raise ValueError(f"Root cert {root_fp} does not have KeyUsage keyCertSign=True")
    _verify_x509_cert_signature(root, root)


def _verify_cert_chain(
    leaf_fp: str,
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
    chains_by_leaf: dict[str, list[str]],
    at_time: datetime,
    expected_eku: x509.ObjectIdentifier,
    expected_dns: str | None = None,
) -> set[str]:
    """Verify certificate chain via `PolicyBuilder` at `at_time` and return used fingerprints."""
    if leaf_fp not in certs_by_fp:
        raise ValueError(f"Missing certificate {leaf_fp}.der")
    if leaf_fp not in chains_by_leaf:
        raise ValueError(f"Missing chain file {leaf_fp}.chain.json")

    chain_fps = chains_by_leaf[leaf_fp]
    if len(chain_fps) < MIN_CHAIN_LENGTH:
        raise ValueError(f"Chain for {leaf_fp} must include at least root and leaf certificates")
    if len(set(chain_fps)) != len(chain_fps):
        raise ValueError(f"Chain for {leaf_fp} contains duplicate certificates")
    if chain_fps[-1] != leaf_fp:
        raise ValueError(f"Chain for {leaf_fp} must end with leaf certificate {leaf_fp}")

    certs: list[x509.Certificate] = []
    for fp in chain_fps:
        if fp not in certs_by_fp:
            raise ValueError(f"Missing chain certificate {fp}.der referenced by {leaf_fp}.chain.json")
        certs.append(certs_by_fp[fp][1])

    root, intermediates, leaf = certs[0], certs[1:-1], certs[-1]
    _validate_root_ca(root, chain_fps[0])
    builder = PolicyBuilder().store(Store([root])).time(at_time)

    if expected_dns is not None:
        builder.build_server_verifier(DNSName(expected_dns)).verify(leaf, intermediates)
        eku = leaf.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        if expected_eku not in eku:
            raise ValueError(f"Leaf cert {leaf_fp} missing expected EKU {expected_eku.dotted_string}")
    else:
        def _require_ee_ku(_policy, _cert, ku) -> None:
            if not (ku.digital_signature or ku.content_commitment) or ku.key_cert_sign:
                raise ValueError(f"TSA leaf cert {leaf_fp} has invalid KeyUsage for timestamping")

        def _require_ee_eku(_policy, _cert, ext) -> None:
            if expected_eku not in ext:
                raise ValueError(f"Leaf cert {leaf_fp} missing expected EKU {expected_eku.dotted_string}")

        def _check_ca_eku(_policy, _cert, ext) -> None:
            if ext is not None and (
                expected_eku not in ext and ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in ext
            ):
                raise ValueError("Intermediate CA EKU does not permit timestamping")

        ca_policy = ExtensionPolicy.webpki_defaults_ca().may_be_present(
            x509.ExtendedKeyUsage, Criticality.AGNOSTIC, _check_ca_eku
        )
        ee_policy = (
            ExtensionPolicy.webpki_defaults_ee()
            .may_be_present(x509.SubjectAlternativeName, Criticality.AGNOSTIC, None)
            .require_present(x509.KeyUsage, Criticality.AGNOSTIC, _require_ee_ku)
            .require_present(x509.ExtendedKeyUsage, Criticality.CRITICAL, _require_ee_eku)
        )
        builder.extension_policies(
            ca_policy=ca_policy, ee_policy=ee_policy
        ).build_client_verifier().verify(leaf, intermediates)

    return set(chain_fps)


def _load_certs() -> tuple[dict[str, tuple[bytes, x509.Certificate]], list[str]]:
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]] = {}
    errors: list[str] = []
    if not CERTS_DIR.exists():
        return certs_by_fp, errors
    for der_path in sorted(CERTS_DIR.glob("*.der")):
        raw = der_path.read_bytes()
        fp = cert_fingerprint(raw)
        if der_path.stem != fp:
            errors.append(f"Cert filename mismatch: {der_path.name} != {fp}.der")
            continue
        certs_by_fp[fp] = (raw, x509.load_der_x509_certificate(raw))
    return certs_by_fp, errors


def _load_chains(chain_validators: dict[int, Draft202012Validator]) -> dict[str, list[str]]:
    chains_by_leaf: dict[str, list[str]] = {}
    if not CERTS_DIR.exists():
        return chains_by_leaf
    for chain_path in sorted(CERTS_DIR.glob("*.chain.json")):
        leaf_fp = chain_path.name[: -len(".chain.json")]
        data = json.loads(
            chain_path.read_text(encoding="utf-8"),
            object_pairs_hook=_no_duplicate_keys_hook,
        )
        _validate_versioned_schema(data, chain_path, chain_validators)
        chains_by_leaf[leaf_fp] = data["chain"]
    return chains_by_leaf


def _verify_payload_blob(
    data: dict,
    json_name: str,
    referenced_blobs: set[str],
) -> list[str]:
    payload = data.get("payload")
    if data["status"] == "error":
        return [f"status=error but payload is not null in {json_name}"] if payload is not None else []
    if payload is None:
        return [f"status=ok but payload=null in {json_name}"]

    blob_sha = payload["sha256"]
    referenced_blobs.add(blob_sha)
    blob_path = BLOBS_DIR / f"{blob_sha}.txt"
    if not blob_path.exists():
        return [f"Missing blob {blob_path.relative_to(REPO_ROOT)}"]

    errors: list[str] = []
    blob_bytes = blob_path.read_bytes()
    if hashlib.sha256(blob_bytes).hexdigest() != blob_sha:
        errors.append(f"Blob SHA-256 mismatch: {blob_path.name}")
    if len(blob_bytes) != payload["size_bytes"]:
        errors.append(f"Blob size_bytes mismatch in {json_name}")
    entry_count = sum(1 for ln in blob_bytes.splitlines() if ln.strip())
    if entry_count != payload["entry_count"]:
        errors.append(f"Blob entry_count mismatch in {json_name}")
    return errors


def _verify_tsa_timestamp(
    raw_bytes: bytes,
    tsr_path: Path,
    json_path: Path,
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
    chains_by_leaf: dict[str, list[str]],
    referenced_chains: set[str],
    referenced_certs: set[str],
) -> tuple[datetime, list[str]]:
    errors: list[str] = []
    parsed_tsr = parse_timestamp_response(tsr_path.read_bytes())
    if parsed_tsr.hash_alg_name != HASH_ALG_SHA256 or parsed_tsr.message_imprint != hashlib.sha256(raw_bytes).digest():
        errors.append(f"TSR messageImprint mismatch for {json_path.relative_to(REPO_ROOT)}")

    matched_tsa_fp = next(
        (fp for fp, (raw_cert, _) in certs_by_fp.items() if cert_matches_tsa_sid(raw_cert, parsed_tsr)),
        None,
    )
    if matched_tsa_fp is None:
        errors.append(f"No archived TSA certificate matches SignerInfo.sid in {tsr_path.name}")
        return parsed_tsr.gen_time, errors

    if not cert_has_timestamping_eku(certs_by_fp[matched_tsa_fp][0]):
        errors.append(f"TSA cert {matched_tsa_fp} lacks id-kp-timeStamping EKU")

    referenced_chains.add(matched_tsa_fp)
    referenced_certs.update(
        _verify_cert_chain(
            matched_tsa_fp,
            certs_by_fp,
            chains_by_leaf,
            parsed_tsr.gen_time,
            ExtendedKeyUsageOID.TIME_STAMPING,
        )
    )

    if parsed_tsr.signed_attrs_der_for_verify is not None:
        expected_digest = hashlib.sha256(parsed_tsr.tst_info_der).digest()
        if parsed_tsr.signed_message_digest != expected_digest:
            raise ValueError("CMS SignedAttrs messageDigest missing or does not match TSTInfo")
        signed_data = parsed_tsr.signed_attrs_der_for_verify
    else:
        signed_data = parsed_tsr.tst_info_der

    _verify_cms_signature(
        certs_by_fp[matched_tsa_fp][1].public_key(),
        parsed_tsr.signature_bytes,
        signed_data,
        parsed_tsr.sig_alg_name,
        parsed_tsr.digest_alg_name,
    )
    return parsed_tsr.gen_time, errors


def _verify_time_consistency(
    started_at: datetime,
    gen_time: datetime,
    http_data: dict | None,
    json_name: str,
) -> list[str]:
    errors: list[str] = []
    if abs(gen_time - started_at) > TIME_TOLERANCE:
        errors.append(
            f"TSA genTime {gen_time.isoformat()} diverges from started_at {started_at.isoformat()} in {json_name}"
        )
    if http_data and http_data.get("headers"):
        hdrs = {k.lower(): v for k, v in http_data["headers"]}
        if "date" in hdrs:
            srv_date = email.utils.parsedate_to_datetime(hdrs["date"]).astimezone(timezone.utc)
            age_sec = int(hdrs["age"]) if hdrs.get("age", "").isdigit() else 0
            adjusted_srv = srv_date + timedelta(seconds=age_sec)
            if abs(adjusted_srv - started_at) > TIME_TOLERANCE:
                errors.append(
                    f"HTTP Date (+Age={age_sec}s) {adjusted_srv.isoformat()} diverges from "
                    f"started_at {started_at.isoformat()} in {json_name}"
                )
    return errors


def _verify_hash_chain(checks_by_hash: dict[str, tuple[Path, dict]]) -> list[str]:
    if not checks_by_hash:
        return []
    errors: list[str] = []
    genesis = [h for h, (_, d) in checks_by_hash.items() if d.get("prev_check_sha256") is None]
    if len(genesis) != 1:
        errors.append(f"Expected exactly 1 genesis check (prev_check_sha256=null), found {len(genesis)}")

    referenced_prevs: set[str] = set()
    for path, data in checks_by_hash.values():
        prev_h = data.get("prev_check_sha256")
        if prev_h is not None:
            if prev_h not in checks_by_hash:
                errors.append(f"Broken prev_check_sha256 in {path.relative_to(REPO_ROOT)}: {prev_h}")
            referenced_prevs.add(prev_h)

    tips = [h for h in checks_by_hash if h not in referenced_prevs]
    if len(tips) != 1:
        errors.append(f"Expected exactly 1 chain tip, found {len(tips)}")
    return errors


def _check_orphans(
    referenced_blobs: set[str],
    referenced_chains: set[str],
    referenced_certs: set[str],
    chains_by_leaf: dict[str, list[str]],
    certs_by_fp: dict[str, tuple[bytes, x509.Certificate]],
) -> list[str]:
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
    """Run all integrity checks on `archive/` and return a list of errors (empty = PASS)."""
    if not ARCHIVE_DIR.exists():
        print("No archive/ directory present yet; nothing to verify.")
        return []

    check_validators = _load_validators(SUPPORTED_CHECK_SCHEMAS)
    chain_validators = _load_validators(SUPPORTED_CERT_CHAIN_SCHEMAS)

    certs_by_fp, errors = _load_certs()
    chains_by_leaf = _load_chains(chain_validators)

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
    referenced_certs: set[str] = set()
    referenced_chains: set[str] = set()

    for json_path in json_files:
        raw_bytes = json_path.read_bytes()
        check_hash = hashlib.sha256(raw_bytes).hexdigest()
        data = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_no_duplicate_keys_hook)
        checks_by_hash[check_hash] = (json_path, data)

        tsr_path = Path(f"{json_path}.tsr")
        if not tsr_path.exists():
            errors.append(f"Missing .tsr for {json_path.relative_to(REPO_ROOT)}")
            continue

        try:
            _validate_versioned_schema(data, json_path, check_validators)
            started_at = _parse_utc_iso(data["started_at"])
            finished_at = _parse_utc_iso(data["finished_at"])
            if finished_at < started_at:
                errors.append(f"finished_at < started_at in {json_path.name}")

            errors.extend(_verify_payload_blob(data, json_path.name, referenced_blobs))

            if (tls := data.get("tls")) is not None:
                tls_leaf = tls["leaf_cert_sha256"]
                referenced_chains.add(tls_leaf)
                referenced_certs.update(
                    _verify_cert_chain(
                        tls_leaf,
                        certs_by_fp,
                        chains_by_leaf,
                        started_at,
                        ExtendedKeyUsageOID.SERVER_AUTH,
                        expected_dns=TARGET_HOST,
                    )
                )

            gen_time, tsa_errors = _verify_tsa_timestamp(
                raw_bytes,
                tsr_path,
                json_path,
                certs_by_fp,
                chains_by_leaf,
                referenced_chains,
                referenced_certs,
            )
            errors.extend(tsa_errors)
            errors.extend(_verify_time_consistency(started_at, gen_time, data.get("http"), json_path.name))
        except Exception as exc:  # noqa: BLE001 - collect all verification errors
            errors.append(f"Verification error in {json_path.relative_to(REPO_ROOT)}: {exc}")

    errors.extend(_verify_hash_chain(checks_by_hash))
    errors.extend(
        _check_orphans(referenced_blobs, referenced_chains, referenced_certs, chains_by_leaf, certs_by_fp)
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
