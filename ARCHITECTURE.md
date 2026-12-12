# Architecture & Verification Process

This document describes the end-to-end procedure for fetching, deduplicating, timestamping, and verifying Mojang's official Minecraft server blocklist:

> **`https://sessionserver.mojang.com/blockedservers`**

The goal of this process is to document every individual check—including TLS and HTTP evidence as well as failures—in a tamper-evident, append-only format so that the state of the blocklist at a given point in time can be independently audited years later.

**Requirements:** `Python >= 3.13` (for `SSLSocket.get_verified_chain()`; CI runs Python `3.15`), `openssl` CLI, and the packages in `requirements.txt`.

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
2. **Immediate RFC 3161 Trusted Timestamping:** Immediately after each fetch, the canonical check manifest is cryptographically timestamped by an independent Time Stamping Authority (TSA) using `openssl ts`. This proves that this exact record (including the payload hash and server headers) already existed **no later than that exact point in time**.
3. **Unbroken Hash Chaining (`prev_check_sha256`):** Each check cryptographically references the `SHA-256` hash of its direct predecessor. Deleting, inserting, or replacing individual checks breaks the entire subsequent chain. *(Note: Against retroactively truncating the newest commits at the chain head or rewriting repository history by the repository operator themselves, protection only exists if third parties have cloned or mirrored earlier states.)*
4. **Server, TLS, and Network Evidence:** Remote IP/port, TLS parameters, archived X.509 certificate chains, HTTP status/protocol details, and all raw HTTP response headers (`Date`, `X-Azure-Ref`, `x-minecraft-request-id`, `Cache-Control`, ...) are recorded and cross-checked for temporal consistency.

---

## 2. Directory Structure & Storage Formats

The `archive/` directory is **strictly append-only**: once written, files are never moved, repacked, or edited. Redundant data (unchanged blocklists and recurring certificates) are deduplicated via their `SHA-256` hash.

```text
.
├── .github/
│   └── workflows/
│       └── verify-archive.yml       # Daily, PR & manual integrity verification
├── .gitattributes                   # Enforces byte stability (LF, binary flags, no text merge)
├── .vscode/
│   └── settings.json                # Maps archive JSON files to versioned schemas in editors
├── src/
│   ├── capture.py                   # Data acquisition, deduplication & OpenSSL RFC 3161 timestamping
│   └── verify.py                    # Schema, blob, hash-chain, PolicyBuilder TLS & OpenSSL TSR verifier
├── schemas/
│   ├── check.v1.schema.json         # Immutable JSON Schema (Draft 2020-12) for v1 check manifests
│   └── cert-chain.v1.schema.json    # Immutable JSON Schema (Draft 2020-12) for v1 cert chains
├── archive/
│   ├── blobs/
│   │   └── <sha256>.txt             # Unique blocklists (exact raw bytes, uncompressed)
│   ├── certs/
│   │   ├── <fingerprint>.der        # Individual X.509 certificates (Mojang TLS + TSA) in DER
│   │   └── <leaf_fp>.chain.json     # Once per leaf certificate: ordered root-to-leaf chain
│   └── checks/
│       └── YYYY/MM/DD/
│           ├── YYYY-MM-DDTHH-MM-SS.ffffffZ.json      # Canonical check manifest (UTF-8, LF)
│           └── YYYY-MM-DDTHH-MM-SS.ffffffZ.json.tsr  # RFC 3161 timestamp response
├── ARCHITECTURE.md
├── README.md
└── requirements.txt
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

On each run, `src/capture.py` executes the following steps:

### Step 1: TLS Connection & Certificate Chain
- The connection is established using Python's standard library (`http.client.HTTPSConnection` + `ssl.create_default_context()`); OpenSSL handles IPv4/IPv6 resolution, the TLS handshake, and certificate verification against the OS system trust store.
- Immediately after `conn.connect()`, the following are extracted from `conn.sock`:
  - `remote_ip` and `remote_port` (`sock.getpeername()`)
  - `tls_version` (`sock.version()`, e.g., `TLSv1.3`)
  - `cipher_suite` (`sock.cipher()[0]`)
  - Full verified certificate chain (`sock.get_verified_chain()`) as raw DER bytes (`[leaf, intermediate(s)..., root]`).
- Certificate files are only written to `archive/certs/` after timestamping succeeds (preventing orphan certs on failure):
  - Each certificate in the chain is hashed with `SHA-256` and stored if new as `archive/certs/<fingerprint>.der`.
  - The ordered root-to-leaf list `[root_fp, ..., intermediate_fp, leaf_fp]` is stored once as `archive/certs/<leaf_fp>.chain.json`.

### Step 2: Unconditional HTTP GET (Intentionally Without Caching)
- A standard, unconditional **`GET /blockedservers`** is sent without `If-None-Match` (no `304 Not Modified`) and without artificial `Cache-Control: no-cache`.
- **Why no `If-None-Match`?** On a `304`, the server sends no body; matching the previous blob would rely solely on an `ETag` promise. An unconditional `GET` recomputes the real `SHA-256` over the actual received bytes on every check—at zero extra disk cost thanks to blob deduplication.
- **Why no `no-cache`?** This records the exact behavior and CDN cache headers (`Age`, `X-Cache`, `ETag`, `X-Azure-Ref`) that a regular Minecraft client receives at that moment.
- `http.status`, `http.reason`, `http.version`, and all HTTP response headers (as an ordered list of `[name, value]` pairs preserving order and duplicates) are recorded.

### Step 3: Payload Deduplication
- When `status == 200`, `SHA-256` is computed over the exact received response bytes, along with `size_bytes` and `entry_count` (count of non-empty lines).
- If `archive/blobs/<sha256>.txt` does not yet exist, it is written byte-for-byte after timestamping succeeds.

### Step 4: Canonical Check Manifest
- `archive/checks/YYYY/MM/DD/YYYY-MM-DDTHH-MM-SS.ffffffZ.json` uses the UTC `started_at` timestamp (with `:` replaced by `-` for Windows filesystem compatibility) and fixed formatting rules:
  - UTF-8 without BOM
  - `indent=2`, `sort_keys=True`, trailing `\n` (LF)
  - Link to the previous check via `prev_check_sha256`
- **Important:** The timestamp signature is computed over **these exact serialized bytes** before any check files are written to disk.

#### Example Check Manifest (`2026-12-12T00-17-09.136113Z.json`)

```json
{
  "anomalies": [],
  "finished_at": "2026-12-12T00:17:09.254810Z",
  "http": {
    "headers": [
      ["Date", "Sat, 12 Dec 2026 00:17:09 GMT"],
      ["Content-Type", "text/plain"],
      ["Cache-Control", "max-age=300"],
      ["X-Azure-Ref", "20261212T001709Z-..."],
      ["x-minecraft-request-id", "..."]
    ],
    "reason": "OK",
    "status": 200,
    "version": 11
  },
  "payload": {
    "entry_count": 4359,
    "sha256": "88bd85...",
    "size_bytes": 178718
  },
  "prev_check_sha256": "a3f1c9...",
  "schema_version": 1,
  "started_at": "2026-12-12T00:17:09.136113Z",
  "status": "ok",
  "target": "https://sessionserver.mojang.com/blockedservers",
  "tls": {
    "cipher_suite": "TLS_AES_256_GCM_SHA384",
    "leaf_cert_sha256": "29b282...",
    "remote_ip": "150.171.109.106",
    "remote_port": 443,
    "tls_version": "TLSv1.3"
  }
}
```

---

## 4. Timestamping & Chaining Procedure

### 4.1 Hash Chain (`prev_check_sha256`)
- Before fetching, `find_chain_tip()` determines the unique current tip in `archive/checks/` and verifies there are no broken `prev_check_sha256` references or forks.
- Its `SHA-256` over the exact stored file bytes is recorded as `prev_check_sha256` in the new manifest (`null` for the very first check).

### 4.2 RFC 3161 Trusted Timestamping via OpenSSL (`.tsr`, Cycle-Free)
- Immediately after serializing the `.json` bytes, `capture.py` uses **`openssl ts -query`** (`SHA-256`, with OpenSSL's automatic random nonce) and sends the query to the primary TSA (`http://timestamp.digicert.com`, with fallback to `http://timestamp.sectigo.com`).
- **No TSA circular dependency:** The signed `.json` file intentionally contains **no** `"tsa"` field. Consequently, TSA fallbacks or certificate rotations never require modifying already-hashed manifest bytes.
- **Compact `.tsr` files + automatic capture of new TSA certificates:**
  - If `archive/certs/` already contains certificates, `capture.py` first requests a compact timestamp **without `-cert`** (`certReq=false`, `.tsr` ~1–1.5 KB) and immediately verifies it with **`openssl ts -verify -queryfile ... -in ... -untrusted <archived_certs.pem> -CAfile <system_roots.pem>`** against the OS system trust store.
  - If verification fails because no matching TSA certificate is archived yet (e.g., on the very first run or after a TSA certificate rotation), `capture.py` queries the exact same manifest bytes **once with `-cert`** (`certReq=true`), verifies it with `openssl ts -verify`, extracts the embedded certificates via **`openssl ts -reply -token_out`** + **`openssl pkcs7 -print_certs`**, resolves the chain up to the matching root CA in the OS system trust store, and stores **that exact unmodified `certReq=true` `.tsr` (~6 KB)** alongside the new `.der`/`.chain.json` files.

---

## 5. Edge Cases & Error Handling

To distinguish outages or anomalies from missed runs, **every check** is logged and timestamped:

1. **Network, TLS, or HTTP errors (`5xx`, `429`, timeouts):**
   - A regular check manifest is still written with `"status": "error"`, `"error": { "type": "...", "message": "..." }`, any already-captured `tls` metadata and HTTP status/headers, and `"payload": null`, and is timestamped via RFC 3161.
   - The `prev_check_sha256` chain remains unbroken.
2. **Empty responses (`HTTP 200` with `0` bytes):**
   - Not discarded silently; stored as a regular blob and flagged in `"anomalies"` (`["empty_payload"]`).
3. **Primary TSA outage:**
   - Automatically falls back to the secondary TSA (`http://timestamp.sectigo.com`). Since `.json` contains no `"tsa"` field, its hash remains unchanged.
4. **Microsecond filename precision:**
   - Filenames include UTC microseconds (`YYYY-MM-DDTHH-MM-SS.ffffffZ.json`) to prevent same-second collisions.

---

## 6. Verification & Long-Term Auditability (`verify`)

Any third party can clone the repository and verify the entire history **completely offline** (without internet access or external CA URLs).

### 6.1 Automated Full Verification (`src/verify.py` & GitHub Actions)

`src/verify.py` (run daily at `03:00 UTC`, on `pull_request`, and via `workflow_dispatch` in `.github/workflows/verify-archive.yml`) verifies:

0. **Versioned JSON Schema validation:**
   - Every check manifest and `.chain.json` carries a `schema_version` field (`1` → `schemas/check.v1.schema.json` / `schemas/cert-chain.v1.schema.json`), validated with `Draft202012Validator.FORMAT_CHECKER` and duplicate-key rejection.
   - Future schema changes add new versioned schema files (`v2`, `v3`, ...) while keeping all existing archived JSON files untouched and validatable against their original schema version.
1. **Path, canonical JSON & reference integrity:**
   - Every check path matches `archive/checks/YYYY/MM/DD/<ISO-timestamp>.json` derived from `started_at`, and file bytes match canonical UTF-8 LF JSON (`indent=2`, `sort_keys=True`).
   - Every referenced `payload.sha256` exists as `archive/blobs/<sha256>.txt` with matching `sha256`, `size_bytes`, `entry_count`, `http.status == 200`, and `empty_payload` anomaly flag.
   - Every `.der` certificate filename matches its SHA-256 hash, and every `*.chain.json` has unique entries ending with its leaf fingerprint and starting with a valid self-signed CA root (`issuer == subject`, `BasicConstraints CA=True`, `KeyUsage keyCertSign=True`, valid self-signature).
2. **TLS certificate verification (`PolicyBuilder`):**
   - The archived TLS chain (root → intermediates → leaf) is verified at `started_at` via `cryptography.x509.verification.PolicyBuilder.build_server_verifier(DNSName("sessionserver.mojang.com"))`, enforcing `serverAuth` EKU and confirming all listed chain certificates were actually used (`len(verified_certs) == len(certs)`).
3. **RFC 3161 signature verification (`openssl ts -verify -attime`):**
   - `genTime` and `SignerInfo.sid` are parsed strictly (`strict=True`) via `asn1crypto`.
   - Every `<name>.json.tsr` is verified via **`openssl ts -verify -attime <genTime_epoch>`** against the exact `.json` bytes and the archived TSA chain (`-untrusted` leaf + intermediates, `-CAfile` archived root CA). Verification remains valid years after the TSA certificate expires.
4. **Triple timestamp consistency:**
   - Checks plausibility (`±5 minutes`) between `started_at` / `finished_at`, TSA `genTime`, and HTTP `Date` (requiring explicit timezone info and accounting for any ASCII `Age` header).
5. **Hash chain verification:**
   - Walks backward from the unique tip to genesis via `prev_check_sha256`, rejecting broken links, forks, disconnected cycles, and non-monotonic `started_at` timestamps.
6. **Strict orphan check:**
   - Rejects any unreferenced `.txt` blob, `.chain.json`, `.der` certificate, or `.tsr` file without a matching `.json`.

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
   openssl ts -reply -in archive/checks/YYYY/MM/DD/YYYY-MM-DDTHH-MM-SS.ffffffZ.json.tsr -text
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
     -data archive/checks/YYYY/MM/DD/YYYY-MM-DDTHH-MM-SS.ffffffZ.json \
     -in archive/checks/YYYY/MM/DD/YYYY-MM-SS.ffffffZ.json.tsr \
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
