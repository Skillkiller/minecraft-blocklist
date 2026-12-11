"""Capture Mojang's blockedservers list with full forensic metadata and RFC 3161 timestamp."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import ssl
import sys
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import dns.flags
import dns.rdatatype
import dns.resolver

from rfc3161 import (
    HASH_ALG_SHA256,
    ParsedTsaResponse,
    build_timestamp_request,
    cert_fingerprint,
    cert_has_timestamping_eku,
    cert_issuer_and_subject_der,
    cert_matches_tsa_sid,
    parse_timestamp_response,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_DIR = REPO_ROOT / "archive"
BLOBS_DIR = ARCHIVE_DIR / "blobs"
CERTS_DIR = ARCHIVE_DIR / "certs"
CHECKS_DIR = ARCHIVE_DIR / "checks"
LOCK_FILE = REPO_ROOT / ".capture.lock"

TARGET_HOST = "sessionserver.mojang.com"
TARGET_PORT = 443
TARGET_PATH = "/blockedservers"
TARGET_URL = f"https://{TARGET_HOST}{TARGET_PATH}"
USER_AGENT = "minecraft-blocklist-archive/1.0"

HTTP_TIMEOUT_SECONDS = 15
DNS_TIMEOUT_SECONDS = 10
TSA_TIMEOUT_SECONDS = 15
HTTP_STATUS_OK = 200
CHECK_SCHEMA_VERSION = 1
CERT_CHAIN_SCHEMA_VERSION = 1
TSR_CONTENT_TYPE = "application/timestamp-query"

TSA_URLS = [
    "http://timestamp.digicert.com",
    "http://timestamp.sectigo.com",
]


def utc_iso_micro(dt: datetime) -> str:
    """Format a UTC datetime deterministically with microsecond precision."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def serialize_canonical_json(payload: dict) -> bytes:
    """Serialize `payload` deterministically as UTF-8 LF JSON."""
    return (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


@contextmanager
def capture_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive lockfile to prevent concurrent runs from forking the hash chain."""
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    except FileExistsError as exc:
        raise RuntimeError(
            f"Lockfile {lock_path} already exists; another capture run may be active."
        ) from exc

    try:
        yield
    finally:
        try:
            os.close(fd)
        finally:
            if lock_path.exists():
                lock_path.unlink()


def find_chain_tip(checks_dir: Path) -> str | None:
    """Return the SHA-256 hex digest of the unique current chain tip, or None if empty."""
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

    tips = sorted(all_hashes - referenced_prevs)
    if len(tips) != 1:
        raise RuntimeError(
            f"Expected exactly 1 chain tip in {checks_dir}, found {len(tips)}: {tips}"
        )
    return tips[0]


def store_cert_der(cert_der: bytes) -> str:
    """Store a DER certificate under its SHA-256 fingerprint if not already present."""
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    fp = cert_fingerprint(cert_der)
    dest = CERTS_DIR / f"{fp}.der"
    if not dest.exists():
        dest.write_bytes(cert_der)
    return fp


def store_cert_chain(chain_der: list[bytes]) -> str:
    """Store all certificates in `chain_der` and save `.chain.json` ordered from root to leaf."""
    if not chain_der:
        raise ValueError("Cannot store empty certificate chain")
    fps = [store_cert_der(der) for der in chain_der]
    leaf_fp = fps[0]
    chain_path = CERTS_DIR / f"{leaf_fp}.chain.json"
    if not chain_path.exists():
        payload = {
            "chain": list(reversed(fps)),
            "schema_version": CERT_CHAIN_SCHEMA_VERSION,
        }
        chain_path.write_bytes(serialize_canonical_json(payload))
    return leaf_fp


def find_known_tsa_cert(parsed_tsr: ParsedTsaResponse) -> bytes | None:
    """Search `archive/certs/*.der` for a certificate matching `parsed_tsr`'s SignerIdentifier."""
    if not CERTS_DIR.exists():
        return None
    for der_path in CERTS_DIR.glob("*.der"):
        cert_der = der_path.read_bytes()
        if cert_matches_tsa_sid(cert_der, parsed_tsr):
            return cert_der
    return None


def complete_tsa_chain_with_root(certs_der: list[bytes]) -> list[bytes]:
    """Append matching Root CA from the local trust store if not already in `certs_der`."""
    if not certs_der:
        return []
    by_subject = {cert_issuer_and_subject_der(c)[1]: c for c in certs_der}
    top_issuer, _ = cert_issuer_and_subject_der(certs_der[-1])
    if top_issuer in by_subject:
        return certs_der

    ca_ders = ssl.create_default_context().get_ca_certs(binary_form=True)
    ca_by_subject = {cert_issuer_and_subject_der(c)[1]: c for c in ca_ders}
    if top_issuer in ca_by_subject:
        return [*certs_der, ca_by_subject[top_issuer]]
    return certs_der


def _request_and_validate_tsr(
    tsa_url: str, digest_sha256: bytes, cert_req: bool
) -> tuple[bytes, ParsedTsaResponse]:
    """Send an RFC 3161 TimeStampReq and validate status, imprint, and nonce."""
    tsq_bytes, nonce = build_timestamp_request(digest_sha256, cert_req=cert_req)
    req = urllib.request.Request(
        tsa_url,
        data=tsq_bytes,
        headers={"Content-Type": TSR_CONTENT_TYPE, "User-Agent": USER_AGENT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=TSA_TIMEOUT_SECONDS) as resp:
        if resp.status != HTTP_STATUS_OK:
            raise RuntimeError(f"TSA {tsa_url} returned HTTP {resp.status}")
        tsr_bytes = resp.read()

    parsed = parse_timestamp_response(tsr_bytes)
    if parsed.hash_alg_name != HASH_ALG_SHA256 or parsed.message_imprint != digest_sha256:
        raise ValueError("TSA response messageImprint mismatch")
    if parsed.nonce != nonce:
        raise ValueError("TSA response nonce mismatch")
    return tsr_bytes, parsed


def timestamp_bytes(data_bytes: bytes) -> tuple[bytes, str]:
    """Obtain and validate an RFC 3161 timestamp response for `data_bytes`."""
    digest = hashlib.sha256(data_bytes).digest()
    last_err: Exception | None = None

    for tsa_url in TSA_URLS:
        try:
            tsr_bytes, parsed = _request_and_validate_tsr(tsa_url, digest, cert_req=False)
            if (known_cert := find_known_tsa_cert(parsed)) is not None:
                if not cert_has_timestamping_eku(known_cert):
                    raise ValueError("Matched TSA cert lacks id-kp-timeStamping EKU")
                return tsr_bytes, tsa_url

            # Re-query once with certReq=True and keep that exact response to avoid load-balancer mismatch.
            tsr_full, parsed_full = _request_and_validate_tsr(tsa_url, digest, cert_req=True)
            if not parsed_full.embedded_certs_der:
                raise ValueError(f"TSA {tsa_url} did not return certificates on certReq=True")

            leaf = [c for c in parsed_full.embedded_certs_der if cert_matches_tsa_sid(c, parsed_full)]
            if not leaf:
                raise ValueError("Could not match SignerIdentifier to embedded TSA certificates")
            if not cert_has_timestamping_eku(leaf[0]):
                raise ValueError("TSA signing cert lacks id-kp-timeStamping EKU")

            others = [c for c in parsed_full.embedded_certs_der if c != leaf[0]]
            store_cert_chain(complete_tsa_chain_with_root([leaf[0], *others]))
            return tsr_full, tsa_url
        except Exception as exc:  # noqa: BLE001 - try fallback TSA
            last_err = exc

    raise RuntimeError(f"All TSAs failed; last error: {last_err}")


def resolve_dns_chain(host: str) -> dict:
    """Resolve `host` via dnspython into an ordered chain of CNAME, A, and AAAA records."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT_SECONDS
    resolver.lifetime = DNS_TIMEOUT_SECONDS

    raw_cnames: dict[str, tuple[str, int]] = {}
    a_records: dict[str, list[tuple[str, int]]] = {}
    aaaa_records: dict[str, list[tuple[str, int]]] = {}
    nameservers: set[str] = set()
    dnssec_ad = False

    for rdtype in ("A", "AAAA"):
        try:
            ans = resolver.resolve(host, rdtype, raise_on_no_answer=False)
        except dns.exception.Timeout:
            if rdtype == "A":
                raise
            continue

        if ans.nameserver:
            nameservers.add(str(ans.nameserver))
        if ans.response.flags & dns.flags.AD:
            dnssec_ad = True

        for rrset in ans.response.answer:
            owner = rrset.name.to_text().rstrip(".")
            if rrset.rdtype == dns.rdatatype.CNAME:
                target = rrset[0].target.to_text().rstrip(".")
                raw_cnames.setdefault(owner, (target, rrset.ttl))
            elif rrset.rdtype == dns.rdatatype.A:
                a_records.setdefault(owner, []).extend((r.address, rrset.ttl) for r in rrset)
            elif rrset.rdtype == dns.rdatatype.AAAA:
                aaaa_records.setdefault(owner, []).extend((r.address, rrset.ttl) for r in rrset)

    chain: list[dict[str, object]] = []
    visited: set[str] = set()
    current = host.rstrip(".")
    while current in raw_cnames and current not in visited:
        visited.add(current)
        target, ttl = raw_cnames[current]
        chain.append({"from": current, "to": target, "ttl": ttl, "type": "CNAME"})
        current = target

    for addr, ttl in sorted(a_records.get(current, [])):
        chain.append({"from": current, "to": addr, "ttl": ttl, "type": "A"})
    for addr, ttl in sorted(aaaa_records.get(current, [])):
        chain.append({"from": current, "to": addr, "ttl": ttl, "type": "AAAA"})

    return {
        "chain": chain,
        "dnssec_ad": dnssec_ad,
        "nameservers": sorted(nameservers),
    }


def _select_target_ip(dns_info: dict) -> str:
    """Pick the first A (or AAAA fallback) address from the resolved DNS chain."""
    for rdtype in ("A", "AAAA"):
        for entry in dns_info["chain"]:
            if entry["type"] == rdtype:
                return str(entry["to"])
    raise RuntimeError(f"No A or AAAA records resolved for {TARGET_HOST}")


def _fetch_https_over_ip(target_ip: str) -> tuple[dict, int, list[list[str]], bytes]:
    """Connect directly to `target_ip` with SNI for `TARGET_HOST` and perform unconditional GET."""
    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((target_ip, TARGET_PORT), timeout=HTTP_TIMEOUT_SECONDS)
    try:
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=TARGET_HOST)
    except Exception:
        raw_sock.close()
        raise

    conn = http.client.HTTPSConnection(
        TARGET_HOST, TARGET_PORT, context=ctx, timeout=HTTP_TIMEOUT_SECONDS
    )
    conn.sock = tls_sock
    try:
        peer = tls_sock.getpeername()
        cipher = tls_sock.cipher()
        leaf_fp = store_cert_chain(list(tls_sock.get_verified_chain()))
        tls_info = {
            "cipher_suite": cipher[0] if cipher else None,
            "leaf_cert_sha256": leaf_fp,
            "remote_ip": peer[0],
            "remote_port": peer[1],
            "tls_version": tls_sock.version(),
        }

        conn.request(
            "GET",
            TARGET_PATH,
            headers={"Host": TARGET_HOST, "User-Agent": USER_AGENT},
        )
        resp = conn.getresponse()
        return tls_info, resp.status, [[k, v] for k, v in resp.getheaders()], resp.read()
    finally:
        conn.close()


def fetch_mojang() -> dict:
    """Perform an unconditional HTTPS GET to Mojang's blockedservers endpoint."""
    started_at = datetime.now(timezone.utc)
    dns_info: dict | None = None
    tls_info: dict | None = None
    http_info: dict | None = None
    payload_info: dict | None = None
    payload_bytes: bytes | None = None
    anomalies: list[str] = []
    error_info: dict | None = None
    status_label = "ok"

    try:
        dns_info = resolve_dns_chain(TARGET_HOST)
        tls_info, http_status, raw_headers, body = _fetch_https_over_ip(_select_target_ip(dns_info))
        http_info = {"headers": raw_headers, "status": http_status}

        if http_status == HTTP_STATUS_OK:
            payload_bytes = body
            if len(body) == 0:
                anomalies.append("empty_payload")
            payload_info = {
                "entry_count": sum(1 for line in body.splitlines() if line.strip()),
                "sha256": hashlib.sha256(body).hexdigest(),
                "size_bytes": len(body),
            }
        else:
            status_label = "error"
            error_info = {"message": f"Unexpected HTTP status {http_status}", "type": "http_error"}
    except Exception as exc:  # noqa: BLE001 - capture all fetch failures in archive
        status_label = "error"
        error_info = {"message": str(exc), "type": type(exc).__name__}

    finished_at = datetime.now(timezone.utc)
    return {
        "anomalies": anomalies,
        "dns": dns_info,
        "error": error_info,
        "finished_at": utc_iso_micro(finished_at),
        "http": http_info,
        "payload": payload_info,
        "payload_bytes": payload_bytes,
        "started_at": utc_iso_micro(started_at),
        "started_at_dt": started_at,
        "status": status_label,
        "tls": tls_info,
    }


def allocate_check_paths(started_at: datetime) -> tuple[Path, Path]:
    """Return unique `(json_path, tsr_path)` under `archive/checks/YYYY/MM/DD/`."""
    day_dir = CHECKS_DIR / f"{started_at:%Y}" / f"{started_at:%m}" / f"{started_at:%d}"
    day_dir.mkdir(parents=True, exist_ok=True)
    base = f"{started_at:%H-%M-%S}"
    candidate = day_dir / f"{base}Z.json"
    suffix = 1
    while candidate.exists():
        candidate = day_dir / f"{base}-{suffix}Z.json"
        suffix += 1
    return candidate, Path(f"{candidate}.tsr")


def main() -> int:
    with capture_lock(LOCK_FILE):
        prev_hash = find_chain_tip(CHECKS_DIR)
        result = fetch_mojang()

        manifest = {
            "anomalies": result["anomalies"],
            "dns": result["dns"],
            "finished_at": result["finished_at"],
            "http": result["http"],
            "payload": result["payload"],
            "prev_check_sha256": prev_hash,
            "schema_version": CHECK_SCHEMA_VERSION,
            "started_at": result["started_at"],
            "status": result["status"],
            "target": TARGET_URL,
            "tls": result["tls"],
        }
        if result["error"] is not None:
            manifest["error"] = result["error"]

        json_bytes = serialize_canonical_json(manifest)
        tsr_bytes, used_tsa = timestamp_bytes(json_bytes)

        if result["payload"] is not None and result["payload_bytes"] is not None:
            BLOBS_DIR.mkdir(parents=True, exist_ok=True)
            blob_path = BLOBS_DIR / f"{result['payload']['sha256']}.txt"
            if not blob_path.exists():
                blob_path.write_bytes(result["payload_bytes"])

        json_path, tsr_path = allocate_check_paths(result["started_at_dt"])
        json_path.write_bytes(json_bytes)
        tsr_path.write_bytes(tsr_bytes)

        print(
            f"Captured check ({result['status']}) -> {json_path.relative_to(REPO_ROOT)} "
            f"[TSA: {used_tsa}, TSR: {len(tsr_bytes)} B]"
        )
        return 0


if __name__ == "__main__":
    sys.exit(main())
