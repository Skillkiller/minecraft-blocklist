# Minecraft Blocklist Archive

An automated, append-only archival project that fetches, documents, and cryptographically timestamps Mojang's official blocked servers list (`https://sessionserver.mojang.com/blockedservers`).

## Scope & Goal

- **Scope:** Strictly focused on **data acquisition, deduplicated archival storage, and cryptographic evidence collection** (HTTP response headers, DNS/TLS metadata, certificate chains, hash chaining, and RFC 3161 timestamps).
- **Goal:** Provide a tamper-evident, long-term auditable record of Mojang's blocklist at every check interval, while acknowledging that Mojang does not sign the payload server-side, so only a defense-in-depth chain of corroborating evidence can be collected.

## Documentation

For the full technical specification see [ARCHITECTURE.md](ARCHITECTURE.md).
