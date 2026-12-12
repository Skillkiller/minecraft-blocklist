"""Fetch Mojang's blockedservers list, deduplicate blobs/certs, and maintain hash chain."""

from __future__ import annotations

import hashlib
import http.client
import json
import ssl
import sys
from datetime import datetime, timezone
from http import HTTPStatus
from pathlib import Path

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
CHECK_SCHEMA_VERSION = 1
CERT_CHAIN_SCHEMA_VERSION = 1


def utc_iso_micro(dt: datetime) -> str:
    """Format a UTC datetime with microsecond precision."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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
    manifest, payload_bytes, chain_der, started_at = fetch_once(prev_hash)

    if chain_der is not None:
        store_cert_chain(chain_der)

    if payload_bytes is not None:
        BLOBS_DIR.mkdir(parents=True, exist_ok=True)
        blob_path = BLOBS_DIR / f"{manifest['payload']['sha256']}.txt"
        if not blob_path.exists():
            blob_path.write_bytes(payload_bytes)

    day_dir = CHECKS_DIR / f"{started_at:%Y}" / f"{started_at:%m}" / f"{started_at:%d}"
    day_dir.mkdir(parents=True, exist_ok=True)
    iso_filename = manifest["started_at"].replace(":", "-")
    json_path = day_dir / f"{iso_filename}.json"
    json_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Captured ({manifest['status']}) -> {json_path.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
