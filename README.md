# Sovereign PQC Agent Fabric (`v1.5.0`)

**Sovereign Multi-Agent StateGraph Orchestration, Model Context Protocol (MCP) JSON-RPC 2.0 Runtime, Day-1 NSA `CNSA 2.0` Category-5 (`ML-KEM-1024`, `ML-DSA-87`) + Hybrid NIST FIPS 203/204/205 Post-Quantum Audit Fabric, Cross-Carrier Provenance Taint Engine, Multimodal Steganographic Sanitizer, and USG Dec-2026 5-Agency + 16-Jurisdiction CycloneDX 1.6 `CBOM` Scanner.**

![Sovereign PQC Agent Fabric Architecture](docs/architecture.svg)

---

## Why This Exists

Regulated enterprise systems across **financial services, insurance solvency reporting, telecom core/edge clouds, and critical infrastructure** face two converging architectural mandates:

1. **Deterministic Multi-Agent Governance (*"AI Assists, Never Calculates"*)**: Production agentic workflows cannot rely on unconstrained prompt loops. They require typed cyclic/DAG state machines, parallel retrieval/tool fan-out, bounded retry budgets, tri-state circuit breakers, schema-enforced **Model Context Protocol (MCP)** tool execution, pre-egress PII redaction, and deterministic replay fingerprints.
2. **Post-Quantum Audit Longevity (*Harvest-Now-Decrypt-Later Defense*)**: Multi-agent audit trails carrying 5-to-10+ year statutory retention requirements are vulnerable today to **Harvest-Now-Decrypt-Later (`HNDL`)** interception when sealed exclusively with classical elliptic-curve key exchange.

`sovereign-pqc-agent-fabric` solves both problems in a **zero-fluff, zero-mandatory-dependency Python 3.11–3.13 reference implementation** with pluggable `liboqs` C/HSM and `FastAPI` ASGI adapters.

---

## Core Capabilities

| Subsystem | Module | Key Engineering Guarantees |
| :--- | :--- | :--- |
| **Async StateGraph Engine** | [`src/sovereign_fabric/graph.py`](src/sovereign_fabric/graph.py) | Typed DAG & bounded cyclic state-machine orchestration (`max_steps` loop protection), concurrent `asyncio.gather` fan-out/fan-in with deterministic state reducers, per-node exponential backoff `RetryPolicy`, `CircuitBreaker` (`CLOSED → OPEN → HALF_OPEN`), and SHA-256 `replay_fingerprint` trace digests. |
| **MCP JSON-RPC 2.0 Registry** | [`src/sovereign_fabric/mcp_registry.py`](src/sovereign_fabric/mcp_registry.py) | Full JSON-RPC 2.0 protocol dispatcher (`initialize`, `ping`, `tools/list`, `tools/call`) with Draft 2020-12 JSON Schema argument validation (`-32602` on schema violation), read-only policy annotations, and per-tool latency telemetry. |
| **Enterprise Triage Agents** | [`src/sovereign_fabric/agents.py`](src/sovereign_fabric/agents.py) | `Planner → [HybridRetriever \|\| ToolExecutor] → Verifier → Critic` workflow combining embedded **BM25 + 64-dim hashed cosine vector hybrid search**, deterministic SLA/HNDL anomaly scoring, zero-trust PII scrubbing, and bounded cyclic evidence refinement. |
| **NIST FIPS 203 (`ML-KEM-768` / `ML-KEM-1024`) & X25519 Hybrid Envelope** | [`src/sovereign_fabric/pqc_envelope.py`](src/sovereign_fabric/pqc_envelope.py) | Crypto-agile `KEMProvider` interface with `liboqs` native detection, pure-Python **Module-LWE Lattice KEMs** for both **Category-3 `ML-KEM-768`** ($k=3$) and **strict NSA `CNSA 2.0` Category-5 `ML-KEM-1024`** ($k=4, d_u=11, d_v=5$, `ek=1568B, dk=3168B, ct=1568B`, `--cnsa2-strict`), **FIPS 203 §7.2 `ByteDecode_12` modulus checks**, Fujisaki-Okamoto IND-CCA2 implicit rejection, **RFC 7748 `X25519` + `ML-KEM-768` hybrid KEM**, **RFC 5869 `HKDF-SHA256`**, and **Encrypt-then-MAC**. |
| **NIST FIPS 204 (`ML-DSA-65` / `ML-DSA-87`) & 205 Dual Signatures** | [`src/sovereign_fabric/pqc_signatures.py`](src/sovereign_fabric/pqc_signatures.py) | Dual-assumption post-quantum detached signatures combining **Category-3 `ML-DSA-65`** or **strict NSA `CNSA 2.0` Category-5 `ML-DSA-87`** ($k=8, l=7, \eta=2, \tau=60$, $\mathbb{Z}_{8380417}[X]/(X^{256}+1)$) with **NIST FIPS 205 `SLH-DSA-SHAKE-128s`** via `DualPQCEvidenceSigner`. |
| **Tamper-Evident Audit Ledger** | [`src/sovereign_fabric/audit_ledger.py`](src/sovereign_fabric/audit_ledger.py) | Append-only canonical SHA-256 hash chain (`prev_hash` linkage from genesis) + **RFC 6962 domain-separated binary Merkle tree root** (`0x00` leaf / `0x01` internal node prefixes) sealed inside an `ML-KEM-768` / `ML-KEM-1024` envelope. Any 1-bit flip in ciphertext, AAD, or historical ledger entries triggers immediate deterministic rejection. |
| **Cross-Carrier Provenance Taint Engine** | [`src/sovereign_fabric/cross_carrier_taint.py`](src/sovereign_fabric/cross_carrier_taint.py) | Defends against `CrossCraft` cross-carrier composition attacks (`arXiv:2612.41397`): tracks provenance across `MCP_TOOL`, `SKILL_INSTRUCTION`, `MEMORY_RECALL`, `TRUSTED_USER`, and `SYSTEM_POLICY`, blocks unapproved cross-carrier flows into `network_exfil`, `shell_exec`, `credential_read`, and `memory_poison_write` (`~0.017 ms p50`), and emits `ML-DSA-87`-signed canonical audit records. |
| **Multimodal Steganographic Sanitizer** | [`src/sovereign_fabric/multimodal_sanitizer.py`](src/sovereign_fabric/multimodal_sanitizer.py) | Defends VLM gateways against covert SVG & raster collusion (*Hidden in the Picture* `arXiv:2612.46990`, *Splice* `arXiv:2612.50862`): strips XML comments, `<script>`/`<foreignObject>`/`<metadata>`, `data-*`, and invisible/off-`viewBox` nodes while quantizing SVG coordinates/RGB (`~0.027 ms p50`), and scrubs 2D/3D/PPM/palette raster LSB channels with Westfeld–Pfitzmann PoV $\chi^2$ scoring (`PSNR ~46.36 dB > 38 dB`). |
| **CycloneDX 1.6 CBOM & USG Dec-2026 PQC Cliff Auditor** | [`src/sovereign_fabric/cbom.py`](src/sovereign_fabric/cbom.py) | Audits source & TLS configs against **16 sovereign PQC cutoffs** plus `evaluate_usg_dec2026_pqc_cliff()` enforcing the **Dec 30, 2026 USG 5-Agency (`ODNI`, `ONCD`, `NSA`, `CISA`, `NIST`) PQC Deprecation Cliff** (`<384`-bit ECC, standalone `Ed25519`/`X25519`, `DSA`, `DH<3072`, pairing curves `DEPRECATED_IMMEDIATELY` & `DISALLOWED_AFTER_2027-12-31`; `RSA` & `P-384`/`Ed448` `DEPRECATED_AFTER_2028-12-31`; `CNSA 2.0` `Jan 1, 2027` live NSS gate). |
| **Async HTTP / ASGI Service & CLI** | [`src/sovereign_fabric/server.py`](src/sovereign_fabric/server.py), [`src/sovereign_fabric/cli.py`](src/sovereign_fabric/cli.py) | Zero-dependency `asyncio` HTTP/1.1 service (`/health`, `/mcp`, `/v1/triage`, `/v1/audit/verify`, `/v1/cbom/scan`, `/v1/security/cross-carrier/evaluate`, `/v1/security/multimodal/sanitize-svg`), optional `create_fastapi_app()` ASGI factory, and `--cnsa2-strict` CLI benchmark runner. |

---

## Quick Start (Zero External Dependencies Required)

### 1. Run the End-to-End Multi-Agent + PQC Tamper-Proof Demo & Benchmark

```bash
PYTHONPATH=src python3 -m sovereign_fabric.cli --demo --benchmark 25
```

Sample measured performance on Apple Silicon (`Python 3.13.3`, pure-Python NTT `ML-KEM-768` + 8-step cyclic/parallel `StateGraph` + 9-entry Merkle audit seal & open verification):

- **`ML-KEM-768` KeyGen Latency**: `~1.69 ms`
- **Full End-to-End Triage + PQC Seal + Open/Verify (`p50`)**: `~5.32 ms` (`p95`: `~5.49 ms`)
- **Sustained Throughput**: `~187 full PQC-sealed multi-agent workflows/sec` (single core, stdlib only)
- **Adversarial Checks**: 1-bit ciphertext tamper **REJECTED** (`HMAC-SHA256` / FO implicit rejection) & 1-bit audit chain mutation **DETECTED** with exact corrupted entry index.

### 2. Scan Any Codebase for CycloneDX 1.6 `CBOM` & 16-Jurisdiction PQC Compliance

```bash
PYTHONPATH=src python3 -m sovereign_fabric.cli --cbom . --cbom-as-of 2027-01-01
```

### 3. Run the Automated Test Suite (`45` Unit, NIST/RFC KAT, CNSA 2.0 Day-1, CrossCraft Taint, Multimodal Stego, CBOM & Wire Tests)

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Covers:
- Algebraic equivalence of 7-layer FIPS 203 NTT multiplication vs. $O(n^2)$ negacyclic ring multiplication in $\mathbb{Z}_{3329}[X]/(X^{256}+1)$
- `ML-KEM-768` deterministic keygen/encaps/decaps byte geometry (`pk=1184B`, `ct=1088B`, `sk=2400B`, `ss=32B`) & Fujisaki-Okamoto implicit rejection
- `HKDF-SHA256` domain separation & Encrypt-then-MAC 1-bit ciphertext / KEM capsule / AAD tamper rejection
- `StateGraph` DAG execution, `asyncio.gather` parallel fan-out speedup, bounded cyclic loops, `MaxCyclesExceededError` safety, `RetryPolicy` recovery, and `CircuitBreaker` (`CLOSED → OPEN → HALF_OPEN → CLOSED`) transitions
- MCP JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call`, and Draft 2020-12 JSON Schema rejection (`-32602`)
- Wire-level HTTP/1.1 `/health`, `/mcp`, `/v1/triage`, and `/v1/audit/verify` integration tests

### 3. Launch the Live Async HTTP & MCP JSON-RPC Server

```bash
PYTHONPATH=src python3 -m sovereign_fabric.cli --serve --host 127.0.0.1 --port 8080
```

Query MCP tools over JSON-RPC 2.0:

```bash
curl -s http://127.0.0.1:8080/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

Execute a PQC-sealed multi-agent compliance triage workflow:

```bash
curl -s http://127.0.0.1:8080/v1/triage \
  -H "Content-Type: application/json" \
  -d '{
    "incident_summary": "Edge gateway p99 spike (248ms) on legacy TLS link for user@example.org (SSN 123-45-6789).",
    "telemetry": {
      "p99_latency_ms": 248.4,
      "error_rate_pct": 2.15,
      "retention_years": 10,
      "contains_regulated_data": true,
      "legacy_classical_kex": true
    }
  }'
```

---

## Repository Layout

```text
sovereign-pqc-agent-fabric/
├── README.md
├── INTENT.md
├── LICENSE
├── pyproject.toml
├── docs/
│   └── architecture.svg          # Dark-studio validated architecture diagram
├── src/
│   └── sovereign_fabric/
│       ├── __init__.py           # Public runtime & PQC exports
│       ├── __main__.py           # Module entrypoint
│       ├── graph.py              # Typed Async StateGraph, Parallel Fan-Out, Retries & Breakers
│       ├── mcp_registry.py       # MCP JSON-RPC 2.0 Tool Registry & JSON Schema Validator
│       ├── agents.py             # Planner/Retriever/ToolExecutor/Verifier/Critic + Hybrid Search
│       ├── pqc_envelope.py           # NIST FIPS 203 ML-KEM-768/1024 + X25519 Hybrid + HKDF + EtM
│       ├── pqc_signatures.py         # NIST FIPS 204 ML-DSA-65/87 + FIPS 205 SLH-DSA Dual Signer
│       ├── cross_carrier_taint.py    # CrossCraft Provenance Taint & Sink Policy Engine
│       ├── multimodal_sanitizer.py   # Deterministic SVG & Raster/PPM/Palette LSB Stego Gate
│       ├── cbom.py                   # CycloneDX 1.6 CBOM + 16-Country + USG Dec-2026 Cliff Engine
│       ├── audit_ledger.py           # SHA-256 Hash Chain + RFC 6962 Merkle Tree + PQC Bundle
│       ├── server.py                 # Zero-dep AsyncIO HTTP/1.1 Server + FastAPI ASGI Factory
│       └── cli.py                    # End-to-End Demo, Tamper Simulator & Throughput Benchmark
└── tests/
    └── test_fabric.py                # 45 unit, KAT, CNSA 2.0, taint, stego, CBOM & wire tests (100% pass)
```

---

## Cryptographic & Production Deployment Note

- **Crypto-Agility by Design**: `MLKEM768Engine(prefer_native_liboqs=True)` delegates KEM operations to `liboqs` (`Open Quantum Safe` constant-time C / AVX2 implementation) whenever `liboqs-python` is present, while providing an algebraically faithful pure-Python FIPS 203 Module-LWE NTT implementation for air-gapped CI, deterministic testing, and architectural verification.
- For hardware-backed production key custody, bind `KEMProvider` to an FIPS 140-3 Level 3 HSM or KMS PQC endpoint while keeping the `StateGraph`, `MCPToolRegistry`, and `AuditLedger` layers unchanged.

---

## License

MIT © Aditya Kadiyala
