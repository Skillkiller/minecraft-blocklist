# Architecture & Verification Process

This document describes the end-to-end procedure for fetching, deduplicating, timestamping, and verifying Mojang's official Minecraft server blocklist:

> **`https://sessionserver.mojang.com/blockedservers`**

The goal of this process is to document every individual check—including network, TLS, and HTTP evidence as well as failures—in a tamper-evident, append-only format so that the state of the blocklist at a given point in time can be independently audited years later.

---

## Table of Contents

1. [Cryptographic Limits & Core Principle](#1-cryptographic-limits--core-principle)
2. [Directory Structure & Storage Formats](#2-directory-structure--storage-formats)
3. [Data Acquisition Procedure (`capture`)](#3-data-acquisition-procedure-capture)
4. [Timestamping & Chaining Procedure](#4-timestamping--chaining-procedure)
5. [Edge Cases & Error Handling](#5-edge-cases--error-handling)
6. [Verification & Long-Term Auditability (`verify`)](#6-verification--long-term-auditability-verify)
7. [Byte Stability in Git (`.gitattributes`)](#7-byte-stability-in-git-gitattributes)

---

## 1. Cryptographic Limits & Core Principle

Mojang does **not** provide a server-side cryptographic signature over the payload returned by `https://sessionserver.mojang.com/blockedservers`. Without a server-side signature (or an MPC-TLS protocol such as TLSNotary), it cannot be mathematically proven to a third party with 100% certainty that Mojang served those exact bytes.

Therefore, this archive relies on a **multi-layered defense-in-depth chain of evidence**:

1. **Unmodified Raw Data:** The received blocklist is stored byte-for-byte and referenced by its `SHA-256` hash.
2. **Immediate RFC 3161 Trusted Timestamping:** Immediately after each fetch, the canonical check manifest is cryptographically timestamped by an independent Time Stamping Authority (TSA). This proves that this exact record (including the payload hash and server headers) already existed **no later than that exact point in time**.
3. **Unbroken Hash Chaining (`prev_check_sha256`):** Each check cryptographically references the `SHA-256` hash of its direct predecessor. Deleting, inserting, or replacing individual checks breaks the entire subsequent chain. *(Note: Against retroactively truncating the newest commits at the chain head or rewriting repository history by the repository operator themselves, protection only exists if third parties have cloned or mirrored earlier states.)*
4. **Comprehensive Server, TLS, and Network Evidence:** DNS resolution, remote IP, TLS parameters, archived X.509 certificate chains, and all raw HTTP response headers (`Date`, `X-Azure-Ref`, `x-minecraft-request-id`, `ETag`, ...) are recorded and cross-checked for temporal consistency.

---

## 2. Directory Structure & Storage Formats

The `archive/` directory is **strictly append-only**: once written, files are never moved, repacked, or edited. Redundant data (unchanged blocklists and recurring certificates) are deduplicated via their `SHA-256` hash.

```text
.
├── .github/
│   └── workflows/
│       └── verify-archive.yml       # Periodic integrity verification of the entire archive
├── .gitattributes                   # Enforces byte stability (LF, binary flags, no text merge)
├── src/
│   ├── capture.py                   # Data acquisition, deduplication & RFC 3161 timestamping
│   ├── rfc3161.py                   # RFC 3161 & CMS/X.509 ASN.1 helpers (asn1crypto)
│   └── verify.py                    # Integrity, schema, reference, chain & signature verification
├── schemas/
│   ├── check.v1.schema.json         # Immutable JSON Schema (Draft 2020-12) for v1 check manifests
│   └── cert-chain.v1.schema.json    # Immutable JSON Schema (Draft 2020-12) for v1 cert chains
├── archive/
│   ├── blobs/
│   │   └── <sha256>.txt             # Unique blocklists (exact raw bytes, uncompressed)
│   ├── certs/
│   │   ├── <fingerprint>.der        # Individual X.509 certificates (Mojang TLS + TSA) in DER
│   │   └── <leaf_fp>.chain.json     # Once per leaf certificate: associated intermediate/root chain
│   └── checks/
│       └── YYYY/MM/DD/
│           ├── HH-MM-SSZ.json       # Canonical check manifest (pretty-printed, UTF-8, LF)
│           └── HH-MM-SSZ.json.tsr   # RFC 3161 timestamp response (typically without embedded cert)
├── ARCHITECTURE.md
└── README.md
```

### Why These Exact Formats?

- **`archive/blobs/<sha256>.txt` (uncompressed):**
  - Running `sha256sum` on the file directly yields its filename `<sha256>`.
  - Git already compresses contents in `.git/objects/pack` and can additionally apply **delta compression** between similar versions of uncompressed text files.
  - Blocklists remain directly readable in the browser / on GitHub without decompression.
- **`archive/certs/<fingerprint>.der` (DER format):**
  - The filename corresponds **1:1 to the official X.509 SHA-256 fingerprint** (SHA-256 over the raw DER bytes of the certificate).
  - Avoids ambiguity from Base64 line endings or PEM headers; ~30% smaller than PEM.
- **`archive/certs/<leaf_fp>.chain.json`:**
  - A leaf certificate does not itself contain the fingerprint of its issuing intermediate certificate (only `Issuer`, `AKI`, and optionally an `AIA` URL that may go offline years later).
  - To avoid repeating the full chain on every check, `<leaf_fp>.chain.json` stores **once per new leaf certificate** the complete ordered list of fingerprints from the root CA down to the leaf certificate (`[root_fp, ..., intermediate_fp, leaf_fp]`).
  - Each check manifest therefore only needs to reference `<leaf_fp>`.
  - Archiving the **root CA certificates** used at the time in `archive/certs/` ensures offline verification continues to work even after operating system trust stores retire old root CAs years later.

---

## 3. Data Acquisition Procedure (`capture`)

On each run (e.g., every 15 minutes), `src/capture.py` executes the following steps:

### Step 1: Document DNS Resolution (Eliminating DNS-TOCTOU)
- Before connecting, `sessionserver.mojang.com` is resolved via `dnspython` (`A`, `AAAA`, full `CNAME` chain, `ttl`, `nameservers`, and DNSSEC `AD` flag).
- All resolved DNS data are stored in the check manifest under `dns`.
- To eliminate DNS-TOCTOU (a second internal DNS lookup changing the IP), the TCP socket connects directly to the resolved IP and `ssl.SSLContext.wrap_socket(..., server_hostname="sessionserver.mojang.com")` performs the TLS handshake with proper SNI and certificate verification.

### Step 2: Capture TLS Connection & Certificate Chain
- The connection is established using Python's standard library (`http.client.HTTPSConnection` + `ssl.create_default_context()`); OpenSSL performs the TLS handshake.
- Immediately after `conn.connect()`, the following are extracted from the `SSLSocket`:
  - `remote_ip` and `remote_port` (`sock.getpeername()`)
  - `tls_version` (`sock.version()`, e.g., `TLSv1.3`)
  - `cipher_suite` (`sock.cipher()[0]`)
  - Full verified certificate chain (`sock.get_verified_chain()`) as raw DER bytes (Leaf → Intermediate(s) → Root).
- Each certificate in the chain is hashed with `SHA-256` and—if not already present—stored as `archive/certs/<fingerprint>.der`.
- The mapping `leaf_fp -> [intermediate_fps..., root_fp]` is stored once as `archive/certs/<leaf_fp>.chain.json`.

### Step 3: Unconditional HTTP GET (Intentionally Without Caching)
- A standard, unconditional **`GET /blockedservers`** is sent without `If-None-Match` (no `304 Not Modified`) and without artificial `Cache-Control: no-cache`.
- **Why no `If-None-Match`?** On a `304`, the server sends no body; matching the previous blob would rely solely on an `ETag` promise. An unconditional `GET` recomputes the real `SHA-256` over the actual received bytes on every check—at zero extra disk cost thanks to blob deduplication.
- **Why no `no-cache`?** This records the exact behavior and CDN cache headers (`Age`, `X-Cache`, `ETag`, `X-Azure-Ref`) that a regular Minecraft client receives at that moment.
- All HTTP response headers are stored **as an ordered list of `[name, value]` pairs** so that neither header order nor duplicate headers are lost.

### Step 4: Payload Deduplication
- `SHA-256` is computed over the exact received response bytes.
- If `archive/blobs/<sha256>.txt` does not yet exist, it is written byte-for-byte.
- `size_bytes` and `entry_count` (count of non-empty lines) are also recorded.

### Step 5: Write Canonical Check Manifest
- `archive/checks/YYYY/MM/DD/HH-MM-SSZ.json` is written using fixed formatting rules:
  - UTF-8 without BOM
  - `indent=2`, `sort_keys=True`, trailing `\n` (LF)
  - Link to the previous check via `prev_check_sha256`
- **Important:** The timestamp signature is computed over **these exact bytes written to disk**.

#### Example Check Manifest (`HH-MM-SSZ.json`)

```json
{
  "anomalies": [],
  "dns": {
    "chain": [
      {
        "from": "sessionserver.mojang.com",
        "to": "sessionserver.mojang.com.trafficmanager.net",
        "ttl": 60,
        "type": "CNAME"
      },
      {
        "from": "sessionserver.mojang.com.trafficmanager.net",
        "to": "13.107.213.45",
        "ttl": 2,
        "type": "A"
      }
    ],
    "dnssec_ad": false,
    "nameservers": [
      "1.1.1.1"
    ]
  },
  "finished_at": "2026-12-11T19:05:00.391042Z",
  "http": {
    "headers": [
      ["Content-Type", "text/plain"],
      ["Date", "Fri, 11 Dec 2026 19:05:00 GMT"],
      ["X-Azure-Ref", "20261211T190500Z-..."],
      ["x-minecraft-request-id", "..."]
    ],
    "status": 200
  },
  "payload": {
    "entry_count": 4328,
    "sha256": "4b2277...",
    "size_bytes": 177488
  },
  "prev_check_sha256": "a3f1c9...",
  "schema_version": 1,
  "started_at": "2026-12-11T19:05:00.124810Z",
  "status": "ok",
  "target": "https://sessionserver.mojang.com/blockedservers",
  "tls": {
    "cipher_suite": "TLS_AES_256_GCM_SHA384",
    "leaf_cert_sha256": "9f8e7d...",
    "remote_ip": "13.107.246.45",
    "remote_port": 443,
    "tls_version": "TLSv1.3"
  }
}
```

---

## 4. Timestamping & Chaining Procedure

### 4.1 Hash Chain (`prev_check_sha256`)
- Before writing a new check, the current unique chain tip in `archive/checks/` is determined.
- Its `SHA-256` over the exact stored file bytes is recorded as `prev_check_sha256` in the new manifest (`null` for the very first check).
- This cryptographically chains all checks in order: modifying or removing any check invalidates all subsequent `prev_check_sha256` values and their `.tsr` signatures.

### 4.2 RFC 3161 Trusted Timestamping (`.tsr` without `-cert`, Cycle-Free)
- Immediately after serializing the `.json` file, its `SHA-256` digest together with a random **`nonce`** is sent in an RFC 3161 `TimeStampReq` to the primary TSA (e.g., `http://timestamp.digicert.com`, with configured fallback to a second independent TSA on failure).
- **No TSA circular dependency:** The signed `.json` file intentionally contains **no** `"tsa"` field. Consequently, TSA fallbacks or certificate rotations never require modifying already-hashed manifest bytes. The `.tsr` response already carries the unique `SignerIdentifier` (`IssuerAndSerialNumber` or `SubjectKeyIdentifier`) of the signing TSA certificate in ASN.1 (`SignerInfo.sid`).
- **Compact `.tsr` files (`certReq=false` + automatic capture of new TSA certs):**
  - By default, queries are sent **without `-cert`** (`certReq=false`) so the TSA does not embed its 3–4 KB certificate chain in every check (`.json.tsr` stays ~1–2 KB).
  - If `capture.py` sees that the TSA certificate referenced by `SignerInfo.sid` is not yet in `archive/certs/` (e.g., on the very first run or after a TSA certificate rotation), the exact same file hash is queried **once** with `certReq=true`, and **that exact unmodified `certReq=true` `.tsr` (~5–6 KB)** is stored (preventing any load-balancer mismatch between two separate requests).
  - The certificates embedded in that one-time response are additionally extracted—without modifying the `.tsr` file itself—(leaf, intermediates, and root CA) into `archive/certs/<fingerprint>.der` (+ `<tsa_leaf_fp>.chain.json`). All subsequent runs return to `certReq=false`.
- Upon receipt, `capture.py` immediately validates `PKIStatus` (`granted`), `MessageImprint` (`SHA-256` == file digest), `TSTInfo.nonce`, and the `id-kp-timeStamping` EKU on the signing certificate.

---

## 5. Edge Cases & Error Handling

To distinguish outages or anomalies from missed runs, **every check** is logged and timestamped:

1. **Network, DNS, TLS, or HTTP errors (`5xx`, `429`, timeouts):**
   - A regular check manifest is still written with `"status": "error"`, `"error": { "type": "...", "message": "..." }`, any received HTTP status/headers, and `"payload": null`, and is timestamped via RFC 3161.
   - The `prev_check_sha256` chain remains unbroken.
2. **Empty or unexpectedly short responses (`HTTP 200` with `0` bytes):**
   - Not discarded silently; stored as a regular blob and flagged in `"anomalies"` (e.g., `["empty_payload"]`).
3. **Primary TSA outage:**
   - Automatically falls back to a configured secondary TSA. Since `.json` contains no `"tsa"` field, its hash remains unchanged.
4. **Filename timestamp collisions:**
   - Filenames use UTC seconds (`HH-MM-SSZ.json`). If triggered twice within the same second, a unique suffix prevents overwriting already-signed files.

---

## 6. Verification & Long-Term Auditability (`verify`)

Any third party can clone the repository and verify the entire history **completely offline** (without internet access or external CA URLs).

### 6.1 Automated Full Verification (`src/verify.py` & GitHub Actions)

`src/verify.py` (run periodically and on every push via `.github/workflows/verify-archive.yml`) verifies:

0. **Versioned JSON Schema validation:**
   - Every check manifest and `.chain.json` carries a `schema_version` field (e.g., `1` → `schemas/check.v1.schema.json`), with `.vscode/settings.json` mapping editor validation automatically.
   - Future schema changes add new versioned schema files (`v2`, `v3`, ...) while keeping all existing archived JSON files untouched and validatable against their original schema version.
1. **Reference integrity (no missing files):**
   - Every referenced `payload.sha256` exists as `archive/blobs/<sha256>.txt` and `sha256`, `size_bytes`, and `entry_count` match.
   - Every referenced `tls.leaf_cert_sha256`, every TSA certificate referenced via `SignerInfo.sid` in each `.tsr`, and every entry in the associated `*.chain.json` files exists as `archive/certs/<fingerprint>.der` with a matching SHA-256 filename.
2. **Orphan check (no unreferenced files):**
   - Every file in `archive/blobs/` and every `.chain.json` in `archive/certs/` is directly referenced by at least one valid check; every `.der` file is required by at least one check or by a **valid, itself-referenced** `.chain.json`.
3. **Hash chain verification:**
   - All `.json` files under `archive/checks/` are inventoried and form a single unbroken chain via `prev_check_sha256` with no forks or orphaned entries.
4. **RFC 3161 signature verification (long-term capable with `-attime`):**
   - Every `<name>.json` has a valid `<name>.json.tsr`.
   - The signature is cryptographically verified against the exact bytes of `.json`, the `ExtendedKeyUsage` (`id-kp-timeStamping`) of the TSA certificate, and the full archived TSA certificate chain (leaf + intermediates + archived root CA) **at `genTime` (`-attime`)**. Verification therefore remains valid years after the TSA certificate expires.
5. **TLS certificate verification:**
   - The archived TLS certificate chain (leaf → intermediates → archived root CA) is cryptographically verified—including `SAN` (`sessionserver.mojang.com`), `ExtendedKeyUsage` (`serverAuth`), `BasicConstraints`/`KeyUsage`, and validity period (`NotBefore <= started_at <= NotAfter`).
6. **Triple timestamp consistency:**
   - Checks plausibility between local start/finish times (`started_at` / `finished_at`), the server `Date` header (accounting for any CDN `Age` header), and the TSA `genTime` from `.tsr`.

### 6.2 Manual Spot Check Using Standard Tools (`openssl` & `sha256sum`)

Even without `src/verify.py`, any check can be verified using standard CLI tools:

1. **Verify blocklist blob:**
   ```bash
   sha256sum archive/blobs/<payload_sha256>.txt
   # Must equal <payload_sha256>
   ```
2. **Verify certificate fingerprint:**
   ```bash
   sha256sum archive/certs/<fingerprint>.der
   # Must equal <fingerprint>
   ```
3. **Inspect timestamp contents:**
   ```bash
   openssl ts -reply -in archive/checks/YYYY/MM/DD/HH-MM-SSZ.json.tsr -text
   ```
4. **Verify timestamp against check JSON & archived TSA chain (long-term capable):**
   ```bash
   # Convert TSA leaf and intermediates (from <tsa_leaf_fp>.chain.json) to PEM
   openssl x509 -inform DER -in archive/certs/<tsa_leaf_fp>.der -out tsa_untrusted.pem
   openssl x509 -inform DER -in archive/certs/<tsa_intermediate_fp>.der >> tsa_untrusted.pem

   # Convert archived TSA root CA to PEM
   openssl x509 -inform DER -in archive/certs/<tsa_root_fp>.der -out tsa_root.pem

   # Verify at the recorded genTime Unix epoch
   openssl ts -verify \
     -attime <genTime_unix_epoch> \
     -data archive/checks/YYYY/MM/DD/HH-MM-SSZ.json \
     -in archive/checks/YYYY/MM/DD/HH-MM-SSZ.json.tsr \
     -untrusted tsa_untrusted.pem \
     -CAfile tsa_root.pem
   ```

---

## 7. Byte Stability in Git (`.gitattributes`)

Because changing even a single byte (such as automatic `\n` → `\r\n` conversion or a 3-way merge conflict marker on checkout/merge) would invalidate the SHA-256 hash and `.tsr` signature, `.gitattributes` enforces exact bytes without text merging across the archive:

- `archive/blobs/** -text -merge -diff`
- `archive/checks/**/*.json -text -merge -diff`
- `archive/checks/**/*.tsr binary`
- `archive/certs/**/*.der binary`
- `archive/certs/**/*.chain.json -text -merge -diff`
