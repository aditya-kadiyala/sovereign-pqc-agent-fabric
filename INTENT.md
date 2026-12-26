# INTENT — `sovereign-pqc-agent-fabric` (`v1.1.0`)

- **Why this exists**: Vendor-neutral MIT reference implementation uniting deterministic multi-agent `StateGraph` + MCP JSON-RPC 2.0 orchestration with NIST `FIPS 203` (`X25519 + ML-KEM-768`), `FIPS 204` (`ML-DSA-65`), and `FIPS 205` (`SLH-DSA-SHAKE-128s`) post-quantum audit sealing.
- **Status**: `🟢 Active — v1.1.0 Verified` (`0` client identifiers; `25/25` unit/KAT/wire/hygiene tests passing; `12/12` sovereign PQC jurisdictions `COMPLIANT` via CycloneDX 1.6 `CBOM`).
- **Where we left off**: Unified `v1.1.0` version telemetry across `cli.py` and `server.py`, measured Apple Silicon primitive & end-to-end benchmarks (`5.515 ms p50`, `180.67 workflows/sec`), and published the empirical whitepaper in `98-Outbox` on Dec 26, 2026.
- **Next tiny step**: Commit `v1.1.0`, tag `v1.1.0`, push to `github.com/aditya-kadiyala/sovereign-pqc-agent-fabric`, and mint a Zenodo DOI.
