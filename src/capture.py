"""Fetch Mojang's blockedservers list, deduplicate blobs/certs, hash-chain, and RFC 3161 timestamp."""

from __future__ import annotations

import hashlib
import http.client
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

REPO_ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_DIR = REPO_ROOT / "archive"
BLOBS_DIR = ARCHIVE_DIR / "blobs"
CERTS_DIR = ARCHIVE_DIR / "certs"
CHECKS_DIR = ARCHIVE_DIR / "checks"

TARGET_HOST = "sessionserver.mojang.com"
TARGET_PORT = 443
TARGET_PATH = "/blockedservers"
TARGET_URL = f"https://{TARGET_HOST}{TARGET_PATH}"
USER_AGENT = "Java/25.0.5.1"  # Fake java user agent
HTTP_TIMEOUT_SECONDS = 15
TSA_TIMEOUT_SECONDS = 15
CHECK_SCHEMA_VERSION = 1
CERT_CHAIN_SCHEMA_VERSION = 1
TSR_CONTENT_TYPE = "application/timestamp-query"
WINDOWS_GIT_OPENSSL = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")

TSA_URLS = [
    "http://timestamp.digicert.com",
    "http://timestamp.sectigo.com",
]


def utc_iso_micro(dt: datetime) -> str:
    """Format a UTC datetime with microsecond precision."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def find_openssl_bin() -> str:
    """Locate the `openssl` executable on PATH or Git for Windows fallback."""
    if (found := shutil.which("openssl")) is not None:
        return found
    if WINDOWS_GIT_OPENSSL.exists():
        return str(WINDOWS_GIT_OPENSSL)
    raise RuntimeError("OpenSSL binary not found on PATH; required for RFC 3161 timestamping.")


def find_chain_tip(checks_dir: Path) -> str | None:
    """Return the SHA-256 hex digest of the unique chain tip, or None if no checks exist."""
    if not checks_dir.exists():
        return None
    json_files = sorted(checks_dir.rglob("*.json"))
    if not json_files:
        return None

    all_hashes: set[str] = set()
    referenced_prevs: set[str] = set()
    for path in json_files:
        all_hashes.add(hashlib.sha256(path.read_bytes()).hexdigest())
        data = json.loads(path.read_text(encoding="utf-8"))
        if (prev_hash := data.get("prev_check_sha256")) is not None:
            referenced_prevs.add(prev_hash)

    missing_prevs = referenced_prevs - all_hashes
    if missing_prevs:
        raise RuntimeError(f"Broken prev_check_sha256 reference(s): {sorted(missing_prevs)}")

    tips = sorted(all_hashes - referenced_prevs)
    if len(tips) != 1:
        raise RuntimeError(f"Expected exactly 1 chain tip in {checks_dir}, found {len(tips)}: {tips}")
    return tips[0]


def store_cert_chain(chain_der: list[bytes]) -> str:
    """Store each DER cert by SHA-256 fingerprint and save `.chain.json` (root -> leaf)."""
    if not chain_der:
        raise ValueError("Expected non-empty TLS certificate chain")

    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    fingerprints: list[str] = []
    for cert_der in chain_der:
        fingerprint = hashlib.sha256(cert_der).hexdigest()
        cert_path = CERTS_DIR / f"{fingerprint}.der"
        if not cert_path.exists():
            cert_path.write_bytes(cert_der)
        fingerprints.append(fingerprint)

    leaf_fingerprint = fingerprints[0]
    chain_path = CERTS_DIR / f"{leaf_fingerprint}.chain.json"
    if not chain_path.exists():
        chain_payload = {
            "chain": list(reversed(fingerprints)),
            "schema_version": CERT_CHAIN_SCHEMA_VERSION,
        }
        chain_path.write_text(
            json.dumps(chain_payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return leaf_fingerprint


def _archived_certs_pem(tmp_dir: Path) -> Path | None:
    """Write all currently archived `.der` certs into one PEM bundle for `openssl ts -verify`."""
    if not CERTS_DIR.exists():
        return None
    der_files = sorted(CERTS_DIR.glob("*.der"))
    if not der_files:
        return None
    pem_chunks = [ssl.DER_cert_to_PEM_cert(p.read_bytes()) for p in der_files]
    bundle_path = tmp_dir / "archived_certs.pem"
    bundle_path.write_text("".join(pem_chunks), encoding="ascii")
    return bundle_path


def _system_roots_pem(tmp_dir: Path) -> Path:
    """Export the OS system trust store CAs as a PEM file for `openssl ts -verify`."""
    pem_path = tmp_dir / "system_roots.pem"
    if not pem_path.exists():
        ca_ders = ssl.create_default_context().get_ca_certs(binary_form=True)
        pem_chunks = [ssl.DER_cert_to_PEM_cert(der) for der in ca_ders]
        pem_path.write_text("".join(pem_chunks), encoding="ascii")
    return pem_path


def _extract_tsa_chain_der(openssl_bin: str, tsr_path: Path, tmp_dir: Path) -> list[bytes]:
    """Extract TSA certs from a `certReq=true` `.tsr` and order leaf -> root via system store."""
    token_path = tmp_dir / "token.p7"
    pem_path = tmp_dir / "tsa_certs.pem"
    subprocess.run(
        [openssl_bin, "ts", "-reply", "-in", str(tsr_path), "-token_out", "-out", str(token_path)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [openssl_bin, "pkcs7", "-inform", "DER", "-in", str(token_path), "-print_certs", "-out", str(pem_path)],
        check=True,
        capture_output=True,
    )

    embedded = x509.load_pem_x509_certificates(pem_path.read_bytes())
    trusted_roots = [
        x509.load_der_x509_certificate(der)
        for der in ssl.create_default_context().get_ca_certs(binary_form=True)
    ]
    pool = embedded + trusted_roots

    def _is_tsa_leaf(cert: x509.Certificate) -> bool:
        try:
            bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
            if bc.ca:
                return False
        except x509.ExtensionNotFound:
            pass
        try:
            eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
            return ExtendedKeyUsageOID.TIME_STAMPING in eku
        except x509.ExtensionNotFound:
            return False

    leaf = next((c for c in embedded if _is_tsa_leaf(c)), None)
    if leaf is None:
        raise ValueError("Could not identify TSA leaf certificate in embedded certificates")

    chain = [leaf]
    seen = {leaf.fingerprint}
    current = leaf
    while current.issuer != current.subject:
        issuer_cert = next((c for c in pool if c.subject == current.issuer and c.fingerprint not in seen), None)
        if issuer_cert is None:
            raise ValueError(f"Could not resolve issuer {current.issuer.rfc4514_string()} for TSA chain")
        chain.append(issuer_cert)
        seen.add(issuer_cert.fingerprint)
        current = issuer_cert

    return [c.public_bytes(serialization.Encoding.DER) for c in chain]


def _send_and_verify_tsr(
    openssl_bin: str,
    tsa_url: str,
    data_path: Path,
    tmp_dir: Path,
    cert_req: bool,
    ca_file_pem: Path,
    untrusted_pem: Path | None,
) -> tuple[bytes, Path]:
    """Create a TSQ via OpenSSL, send to `tsa_url`, and verify via `openssl ts -verify`."""
    suffix = "cert" if cert_req else "compact"
    tsq_path = tmp_dir / f"query_{suffix}.tsq"
    tsr_path = tmp_dir / f"reply_{suffix}.tsr"

    query_cmd = [openssl_bin, "ts", "-query", "-data", str(data_path), "-sha256", "-out", str(tsq_path)]
    if cert_req:
        query_cmd.append("-cert")
    subprocess.run(query_cmd, check=True, capture_output=True)

    req = urllib.request.Request(
        tsa_url,
        data=tsq_path.read_bytes(),
        headers={"Content-Type": TSR_CONTENT_TYPE, "User-Agent": USER_AGENT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=TSA_TIMEOUT_SECONDS) as resp:
        if resp.status != HTTPStatus.OK:
            raise RuntimeError(f"TSA {tsa_url} returned HTTP {resp.status}")
        tsr_bytes = resp.read()
    tsr_path.write_bytes(tsr_bytes)

    verify_cmd = [
        openssl_bin,
        "ts",
        "-verify",
        "-queryfile",
        str(tsq_path),
        "-in",
        str(tsr_path),
        "-CAfile",
        str(ca_file_pem),
    ]
    if untrusted_pem is not None:
        verify_cmd.extend(["-untrusted", str(untrusted_pem)])

    proc = subprocess.run(verify_cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip() or f"openssl ts -verify failed ({proc.returncode})")
    return tsr_bytes, tsr_path


def timestamp_json_bytes(json_bytes: bytes) -> tuple[bytes, str, list[bytes] | None]:
    """Obtain and verify an RFC 3161 timestamp via OpenSSL.

    Returns `(tsr_bytes, tsa_url, new_tsa_chain_der_or_none)`.
    """
    openssl_bin = find_openssl_bin()
    last_err: Exception | None = None

    with tempfile.TemporaryDirectory(prefix="blocklist-ts-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        data_path = tmp_dir / "check.json"
        data_path.write_bytes(json_bytes)
        ca_file_pem = _system_roots_pem(tmp_dir)
        archived_pem = _archived_certs_pem(tmp_dir)

        for tsa_url in TSA_URLS:
            # 1. Try compact request (certReq=false) if we already have archived certs
            if archived_pem is not None:
                try:
                    tsr_bytes, _ = _send_and_verify_tsr(
                        openssl_bin, tsa_url, data_path, tmp_dir,
                        cert_req=False, ca_file_pem=ca_file_pem, untrusted_pem=archived_pem,
                    )
                    return tsr_bytes, tsa_url, None
                except Exception:  # noqa: BLE001 - fall back to certReq=true for new/rotated TSA cert
                    pass

            # 2. Fetch with certReq=true, extract TSA cert chain, and keep this unmodified .tsr
            try:
                tsr_bytes, tsr_path = _send_and_verify_tsr(
                    openssl_bin, tsa_url, data_path, tmp_dir,
                    cert_req=True, ca_file_pem=ca_file_pem, untrusted_pem=None,
                )
                tsa_chain_der = _extract_tsa_chain_der(openssl_bin, tsr_path, tmp_dir)
                return tsr_bytes, tsa_url, tsa_chain_der
            except Exception as exc:  # noqa: BLE001 - try fallback TSA
                last_err = exc

    raise RuntimeError(f"All TSAs failed; last error: {last_err}")


def fetch_once(prev_hash: str | None) -> tuple[dict, bytes | None, list[bytes] | None, datetime]:
    """Fetch `TARGET_URL` via HTTPS and return `(manifest, payload_bytes, chain_der, started_at)`."""
    started_at = datetime.now(timezone.utc)
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(
        TARGET_HOST, TARGET_PORT, context=ctx, timeout=HTTP_TIMEOUT_SECONDS
    )

    tls_info: dict | None = None
    chain_der: list[bytes] | None = None
    http_info: dict | None = None
    payload_bytes: bytes | None = None
    payload_info: dict | None = None
    anomalies: list[str] = []
    error_info: dict | None = None
    status = "ok"

    try:
        conn.connect()
        sock = conn.sock
        peer = sock.getpeername()
        cipher = sock.cipher()
        chain_der = sock.get_verified_chain()
        tls_info = {
            "cipher_suite": cipher[0] if cipher else None,
            "leaf_cert_sha256": hashlib.sha256(chain_der[0]).hexdigest(),
            "remote_ip": peer[0],
            "remote_port": peer[1],
            "tls_version": sock.version(),
        }

        conn.request("GET", TARGET_PATH, headers={"Host": TARGET_HOST, "User-Agent": USER_AGENT})
        resp = conn.getresponse()
        headers = resp.getheaders()
        http_info = {
            "headers": headers,
            "reason": resp.reason,
            "status": resp.status,
            "version": resp.version,
        }
        body = resp.read()

        if resp.status == HTTPStatus.OK:
            payload_bytes = body
            if len(body) == 0:
                anomalies.append("empty_payload")
            payload_info = {
                "entry_count": sum(1 for line in body.splitlines() if line.strip()),
                "sha256": hashlib.sha256(body).hexdigest(),
                "size_bytes": len(body),
            }
        else:
            status = "error"
            error_info = {"message": f"Unexpected HTTP status {resp.status}", "type": "http_error"}
    except Exception as exc:  # noqa: BLE001 - capture network/TLS/HTTP failures in archive
        status = "error"
        error_info = {"message": str(exc) or type(exc).__name__, "type": type(exc).__name__}
    finally:
        conn.close()

    finished_at = datetime.now(timezone.utc)
    manifest: dict = {
        "anomalies": anomalies,
        "finished_at": utc_iso_micro(finished_at),
        "http": http_info,
        "payload": payload_info,
        "prev_check_sha256": prev_hash,
        "schema_version": CHECK_SCHEMA_VERSION,
        "started_at": utc_iso_micro(started_at),
        "status": status,
        "target": TARGET_URL,
        "tls": tls_info,
    }
    if error_info is not None:
        manifest["error"] = error_info
    return manifest, payload_bytes, chain_der, started_at


def main() -> int:
    prev_hash = find_chain_tip(CHECKS_DIR)
    manifest, payload_bytes, tls_chain_der, started_at = fetch_once(prev_hash)

    json_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    tsr_bytes, used_tsa, tsa_chain_der = timestamp_json_bytes(json_bytes)

    if tls_chain_der is not None:
        store_cert_chain(tls_chain_der)
    if tsa_chain_der is not None:
        store_cert_chain(tsa_chain_der)

    if payload_bytes is not None:
        BLOBS_DIR.mkdir(parents=True, exist_ok=True)
        blob_path = BLOBS_DIR / f"{manifest['payload']['sha256']}.txt"
        if not blob_path.exists():
            blob_path.write_bytes(payload_bytes)

    day_dir = CHECKS_DIR / f"{started_at:%Y}" / f"{started_at:%m}" / f"{started_at:%d}"
    day_dir.mkdir(parents=True, exist_ok=True)
    iso_filename = manifest["started_at"].replace(":", "-")
    json_path = day_dir / f"{iso_filename}.json"
    tsr_path = Path(f"{json_path}.tsr")

    json_path.write_bytes(json_bytes)
    tsr_path.write_bytes(tsr_bytes)

    print(
        f"Captured ({manifest['status']}) -> {json_path.relative_to(REPO_ROOT)} "
        f"[TSA: {used_tsa}, TSR: {len(tsr_bytes)} B]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
