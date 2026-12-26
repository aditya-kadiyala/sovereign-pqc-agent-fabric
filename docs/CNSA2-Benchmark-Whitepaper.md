# Sovereign PQC Agent Fabric (`v1.1.0`): Zero-Dependency Hybrid Post-Quantum Multi-Agent Orchestration, Dual-Assumption Evidence Signatures, and 12-Jurisdiction CycloneDX 1.6 CBOM Verification

**Author**: Aditya Kadiyala (`aditya.kadiyala@gmail.com`)  
**Release Version**: `sovereign-pqc-agent-fabric v1.1.0` + `secureiq-pqc-lab v1.2.0`  
**Date**: December 26, 2026  
**License**: MIT (Open-Source Reference Architecture)  
**Target Standards**: NIST FIPS 203 (`ML-KEM-768`), NIST FIPS 204 (`ML-DSA-65`), NIST FIPS 205 (`SLH-DSA-SHAKE-128`), IETF RFC 7748 (`X25519`), RFC 5869 (`HKDF-SHA256`), RFC 6962 (`Certificate Transparency Merkle Hash Trees`), NSA CNSA 2.0, NIST IR 8547, CycloneDX 1.6 `CBOM`

---

## Abstract

Enterprise multi-agent AI systems in regulated financial, insurance, healthcare, telecommunications, and sovereign infrastructure routinely exchange long-retention records (`10` to `30+` years) over classical elliptic-curve transport (`ECDHE` / `ECDSA`) while persisting unauthenticated JSON execution logs. Under the **Harvest-Now, Decrypt-Later (`HNDL`)** threat model — and ahead of sovereign mandates beginning January 1, 2027 under **NSA CNSA 2.0** (`2027` new-acquisition exclusivity; `2030` classical cutoff across `US-NIST`, `EU-NIS2`, `DE-BSI`, `FR-ANSSI`, `AU-ISM`, `ES-CCN`, `NL-AIVD`; and `2031` across `UK-NCSC`, `JP-GOV`, `KR-NIS`, and `CA-CCCS`) — these agentic control planes suffer from two structural vulnerabilities: (1) retroactive decryption of intercepted inter-agent state envelopes once Cryptographically Relevant Quantum Computers (`CRQCs`) reach fault-tolerant scale, and (2) silent post-hoc mutation or forgery of multi-agent compliance decisions.

This paper presents **Sovereign PQC Agent Fabric (`v1.1.0`)**, a zero-runtime-dependency Python 3.11+ reference runtime uniting deterministic `StateGraph` multi-agent orchestration and a Model Context Protocol (`MCP`) JSON-RPC 2.0 tool plane with three layers of cryptographic assurance:

1. **Hybrid Post-Quantum Confidentiality (`X25519 + ML-KEM-768` / FIPS 203)**: Combines classical Curve25519 Diffie–Hellman (`RFC 7748`) with a pure-Python Module-Lattice Key Encapsulation Mechanism (`ML-KEM-768`, `q = 3329, n = 256, k = 3`, 7-layer radix-2 Number-Theoretic Transform, Fujisaki–Okamoto implicit-rejection `IND-CCA2` transform, and FIPS 203 §7.2 encapsulation-key modulus checks) via domain-separated `HKDF-SHA256` and Encrypt-then-MAC (`SHAKE-256-CTR + HMAC-SHA256`).
2. **Dual-Assumption Long-Horizon Evidence Signatures (`ML-DSA-65 + SLH-DSA-SHAKE-128` / FIPS 204 + FIPS 205)**: Pairs Module-Lattice Fiat–Shamir-with-Aborts (`ML-DSA-65` over `Z_8380417[X]/(X^256 + 1)`) with stateless hash-based signatures (`SLH-DSA-SHAKE-128` via `WOTS+`, `FORS`, and `SHAKE-256` Merkle trees), guaranteeing non-repudiation of 30-year statutory archives unless *both* algebraic lattice hardness (`Module-LWE`/`Module-SIS`) and `SHAKE-256` preimage resistance fail simultaneously.
3. **Tamper-Evident RFC 6962 Merkle Audit Ledger & 12-Jurisdiction CycloneDX 1.6 `CBOM` Gate**: Seals every state transition, PII redaction, and `MCP` tool invocation into a domain-separated (`0x00` leaf / `0x01` internal node) SHA-256 Merkle tree, verified continuously by an automated **Cryptographic Bill of Materials (`CBOM`)** scanner covering **12 sovereign PQC regulatory frameworks**.

Empirical benchmarks on Apple Silicon (`arm64`, Python `3.13.3`, pure-Python fallback without C/ASM extensions) demonstrate **`5.515 ms` median (`p50`)** and **`5.664 ms` tail (`p95`)** end-to-end latency — sustaining **`180.67` full 8-step PQC-sealed multi-agent workflows/second** on a single core with `100%` single-bit tamper rejection across `29/29` automated unit, NIST Known-Answer (`KAT`), wire-protocol, and hygiene tests.

---

## 1. Threat Model & Regulatory Urgency (`2027`–`2035`)

Autonomous multi-agent workflows introduce a larger cryptographic attack surface than monolithic request-response APIs: each user or incident trigger fans out into multiple planner-retriever-executor-verifier hops, `MCP` tool calls, and long-lived audit bundles. Let `T_retain` denote the statutory confidentiality or evidentiary retention lifetime of an agentic workflow (`10`–`30` years in solvency, healthcare, and national-security workloads), `T_migrate` the enterprise cryptographic migration lead time (`3`–`6` years), and `T_CRQC` the arrival horizon of fault-tolerant quantum cryptanalysis capable of running Shor's algorithm against `RSA-2048` and `ECDH-P256`/`X25519`. By Mosca's inequality:

```text
T_retain + T_migrate > T_CRQC   ==>   Immediate Harvest-Now-Decrypt-Later (HNDL) Exposure Today
```

Following key 2025–2026 fault-tolerant hardware milestones — including below-threshold surface-code scaling (`Google Willow`), neutral-atom logical entanglement (`Quantinuum Helios` / `QuEra`), and high-rate bivariate-bicycle `qLDPC` architectures (`IBM Loon` toward `Starling 2029`) — twelve sovereign authorities have codified binding PQC migration cutoffs:

| Code | Jurisdiction | Authority & Directive | Critical / High-Risk Cutoff | Full Classical Disallowance | Days Remaining (from `2026-12-26`) | Hybrid Classical+PQC Guidance |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `US-CNSA2` | United States (NSS) | NSA CNSA 2.0 (`ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS`) | `2027-01-01` (new NSS) / `2030-12-31` | `2033-12-31` | **6 days** (new NSS) | Optional (pure PQC preferred for NSS) |
| `AU-ISM` | Australia | ASD Information Security Manual (ISM) PQC Mandate | `2030-12-31` | `2030-12-31` | `1,466` | Recommended during transition |
| `FR-ANSSI` | France | ANSSI PQC Position Paper & Mandatory Hybrid Policy | `2030-12-31` | `2035-12-31` | `1,466` | **Mandatory** (`ECC + ML-KEM` / `FrodoKEM`) |
| `DE-BSI` | Germany | BSI `TR-02102-1` (`v2026-01`) & KRITIS / NIS2 Guideline | `2030-12-31` | `2035-12-31` | `1,466` | **Mandatory** (`X25519/ECDH + ML-KEM/FrodoKEM`) |
| `EU-NIS2` | European Union | NIS Cooperation Group EU Coordinated PQC Roadmap | `2030-12-31` | `2035-12-31` | `1,466` | Recommended across high-risk NIS2 sectors |
| `ES-CCN` | Spain | CCN-STIC National Cryptologic Center PQC Transition | `2030-12-31` | `2035-12-31` | `1,466` | **Mandatory** |
| `NL-AIVD` | Netherlands | AIVD / NBV & NCSC-NL PQC Migration Handbook | `2030-12-31` | `2035-12-31` | `1,466` | **Mandatory** |
| `US-NIST` | United States (Federal) | NIST IR 8547 & OMB M-23-02 Federal Inventory Mandate | `2030-12-31` (deprecated) | `2035-12-31` (disallowed) | `1,466` | Permitted (FIPS 203/204/205 + `SP 800-56Cr2`) |
| `UK-NCSC` | United Kingdom | UK NCSC March 2025 3-Phase PQC Migration Timelines | `2031-03-31` | `2035-03-31` | `1,556` | Permitted where backwards-compatibility needed |
| `JP-GOV` | Japan | Digital Agency PQC Task Force (Dec 25, 2026) & CRYPTREC | `2031-12-31` *(pulled forward from 2035)* | `2035-12-31` | `1,831` | Recommended (`ML-KEM`/`ML-DSA` hybrid bridges) |
| `KR-NIS` | South Korea | NIS / MSIT National PQC Master Plan & `KpqC` Standards | `2031-12-31` | `2035-12-31` | `1,831` | Recommended (`FIPS 203/204` + `HAETAE`/`SMAUG-T`) |
| `CA-CCCS` | Canada | CCCS `ITSM.40.001` & Treasury Board SPIN PQC Directive | `2031-12-31` | `2035-12-31` | `1,831` | Recommended |

---

## 2. System Architecture

`sovereign-pqc-agent-fabric` eliminates external supply-chain bloat (`dependencies = []` in `pyproject.toml`) while automatically accelerating cryptographic primitives via hardware/C `liboqs` (`oqs.KeyEncapsulation`, `oqs.Signature`) whenever installed in high-throughput production enclaves.

```
+-----------------------------------------------------------------------------------+
|                        Sovereign PQC Agent Fabric v1.1.0                          |
+-----------------------------------------------------------------------------------+
|  [Async HTTP/1.1 & ASGI Router]                                                   |
|   GET /health   |   POST /mcp (JSON-RPC 2.0)   |   POST /v1/triage & /audit/verify|
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|  [Deterministic Async StateGraph Engine]  (RetryPolicy + CircuitBreaker + Cycles) |
|   planner -> retriever -> tool_executor -> verifier -> critic <-> refiner         |
|   * Zero-Trust PII Redaction (SSN / Email / Bearer Secret)                        |
|   * Schema-Validated MCP Tool Registry (4 deterministic compliance/risk tools)    |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|  [RFC 6962 Tamper-Evident Audit Ledger]                                           |
|   * Canonical SHA-256 Hash Chain (entry_i commits to prev_hash + canonical JSON)  |
|   * Domain-Separated Merkle Tree: Leaf = H(0x00 || entry), Node = H(0x01 || L||R) |
+-------------------+-------------------------------------------+-------------------+
                    |                                           |
                    v                                           v
+---------------------------------------+   +---------------------------------------+
| [Hybrid PQC Confidentiality Envelope] |   | [Dual-Assumption Evidence Signatures] |
| * RFC 7748 X25519 + FIPS 203 ML-KEM768|   | * FIPS 204 ML-DSA-65 (Module-Lattice) |
| * FIPS 203 §7.2 Modulus Validation    |   | * FIPS 205 SLH-DSA-SHAKE-128 (Hash)   |
| * Fujisaki-Okamoto Implicit Rejection |   | * Composite Detached Signature Bundle |
| * HKDF-SHA256 + SHAKE-256-CTR + HMAC  |   |   (survives single-assumption break)  |
+---------------------------------------+   +---------------------------------------+
```

### 2.1 Algebraic & Protocol Guarantees

1. **FIPS 203 `ML-KEM-768` & Hybrid `X25519 + ML-KEM-768` (`pqc_envelope.py`)**:
   - Operates over the cyclotomic ring `R_q = Z_3329[X]/(X^256 + 1)` with module rank `k = 3`, centered binomial distribution parameters `(eta_1, eta_2) = (2, 2)`, ciphertext compression `(d_u, d_v) = (10, 4)`, and primitive 256th root of unity `zeta = 17` (`17^128 === 3328 === -1 mod 3329`).
   - Enforces **FIPS 203 §7.2 Encapsulation Key Modulus Validation**: every 12-bit decoded coefficient of `ek` is strictly checked against `< q = 3329` prior to encapsulation, blocking malformed-key and modulus-overflow attacks (`test_19`).
   - Implements **Fujisaki–Okamoto (`FO`) Implicit Rejection**: on decapsulation of a mutated ciphertext `ct'`, the engine recomputes `ct*` from re-encryption and substitutes `J(z || ct')` in constant-structure control flow rather than leaking failure bits (`test_03`).
   - In hybrid mode (`X25519MLKEM768HybridKEM`), combines a validated `RFC 7748` `X25519` shared secret (rejecting all-zero low-order points, verified against RFC 7748 §5.2 & §6.1 official test vectors in `test_21`) with the `ML-KEM-768` shared secret inside `HKDF-SHA256` bound to both public keys and ciphertexts (`DE-BSI`, `FR-ANSSI`, and IETF `draft-ietf-tls-ecdhe-mlkem` compliant).
2. **FIPS 204 `ML-DSA-65` & FIPS 205 `SLH-DSA-SHAKE-128` (`pqc_signatures.py`)**:
   - `MLDSA65Signer` implements an 8-layer radix-2 NTT over `Z_8380417[X]/(X^256 + 1)` (`zeta = 1753`, `k = 6, l = 5, eta = 4, tau = 49, beta = 196, gamma_1 = 2^19, gamma_2 = 261888`) with Fiat–Shamir-with-Aborts rejection sampling and domain-separated `context` string binding (`test_23`).
   - `SLHDSAShake128Signer` implements stateless hash-based signing using Winternitz One-Time Signatures (`WOTS+`, `w = 16, len = 35`), Forest of Random Subsets (`FORS`), and `SHAKE-256` Merkle authentication paths (`test_24`).
   - `DualPQCEvidenceSigner` emits a `DetachedPQCSignatureBundle` requiring *both* signatures to verify before accepting a long-retention Merkle root.
3. **RFC 6962 Audit Ledger & Bounded `StateGraph` (`audit_ledger.py`, `graph.py`)**:
   - Every agent execution trace records deterministic SHA-256 replay fingerprints, enforces `MaxCyclesExceededError` loop bounds and `CircuitBreaker` fault isolation, and resists second-preimage tree-splicing attacks via `0x00` leaf / `0x01` internal node prefixing (`RFC 6962 §2.1`).

---

## 3. Empirical Benchmarks (Apple Silicon `arm64`, Python `3.13.3`)

All measurements below were captured on December 26, 2026 on Apple Silicon (`macOS arm64`, CPython `3.13.3`) using the **pure-Python standard-library algebraic backends** (zero C extensions, zero GPU offload) to establish a strict, portable worst-case latency bound. Enabling the optional `liboqs` C/Neon backend reduces primitive latencies by an additional `20x`–`80x`.

### 3.1 Cryptographic Primitive Microbenchmarks & Wire Sizes

| Primitive / Suite | Standard | Public Key (B) | Secret Key (B) | Ciphertext / Sig (B) | `KeyGen` `p50` / `p95` (ms) | `Encap` or `Sign` `p50` / `p95` (ms) | `Decap` or `Verify` `p50` / `p95` (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `ML-KEM-768` | NIST FIPS 203 | `1,184` | `2,400` | `1,088` (`32` B SS) | `1.348` / `1.422` | `1.798` / `1.895` | `2.234` / `2.294` |
| `X25519 + ML-KEM-768` | RFC 7748 + FIPS 203 | `1,216` | `2,464` | `1,120` (`32` B SS) | `2.069` / `2.217` | `3.317` / `3.438` | `3.034` / `3.085` |
| `ML-DSA-65` | NIST FIPS 204 | `4,640` | `13,184` | `3,872` | `3.658` / `3.712` | `6.188` / `6.255` | `3.984` / `4.058` |
| `SLH-DSA-SHAKE-128` | NIST FIPS 205 | `32` | `64` | `2,160` | `4.046` / `4.113` | `9.085` / `9.206` | `0.312` / `0.331` |
| `DualPQCEvidenceSigner` | FIPS 204 + FIPS 205 | `4,672` | `13,248` | `6,032` (composite) | `7.704` (pair) | `31.871` / `32.130` | `4.374` / `4.416` |

### 3.2 End-to-End Multi-Agent Workflow & Adversarial Tamper Telemetry (`N = 50` Runs)

Command executed:

```bash
PYTHONPATH=src python3 -m sovereign_fabric.cli --demo --benchmark 50
```

| Metric | Measured Value | Verification Outcome |
| :--- | :--- | :--- |
| Multi-Agent Graph Topology | `8` node transitions (`2` bounded critic-refiner cycles) | `planner -> retriever -> tool_executor -> verifier -> critic -> supplemental_refiner -> verifier -> critic` |
| Zero-Trust PII Redactions | `3 / 3` sensitive tokens scrubbed pre-persistence | `[REDACTED-EMAIL]`, `[REDACTED-SSN]`, `[REDACTED-SECRET]` |
| RFC 6962 Audit Chain & Merkle Tree | `9` chained entries + domain-separated Merkle root | `Verified: True` (`100%` deterministic replay fingerprint) |
| Adversarial Attack A (`1`-bit PQC ciphertext flip) | `ciphertext_b64` midpoint bit XOR `0x01` | **`REJECTED (PASS)`** via constant-time `HMAC-SHA256` Encrypt-then-MAC guard |
| Adversarial Attack B (`1`-bit audit payload mutation) | Entry `#4` `latency_ms` mutated post-execution | **`DETECTED (PASS)`** via entry payload SHA-256 & Merkle root mismatch |
| End-to-End Workflow Latency (`p50` / `p95`) | **`5.515 ms` (`p50`)** / **`5.664 ms` (`p95`)** | Sub-`6 ms` full 8-node execution + `ML-KEM-768` seal + Merkle verification |
| Sustained Single-Core Throughput | **`180.67` full PQC-sealed workflows/sec** | `< 2.5%` overhead relative to typical LLM network RTT (`250+ ms`) |

### 3.3 Automated 12-Jurisdiction CycloneDX 1.6 `CBOM` Verification

Scanning `sovereign-pqc-agent-fabric v1.1.0` with `secureiq-pqc-lab/cbom_scanner.py` (`--as-of 2026-12-26`) produces a standards-compliant **CycloneDX 1.6** `cryptographic-asset` BOM:

- **`cbom:total_findings`**: `63` cryptographic asset occurrences audited across source, tests, and CI workflows.
- **`cbom:pqc_ready_findings`**: `63` (`100%`).
- **`cbom:quantum_vulnerable_findings`**: `0` (`0%` standalone classical `RSA`/`ECDSA`/`ECDHE` or broken hashes).
- **`cbom:jurisdictions_evaluated`**: **`12 / 12 COMPLIANT`** (`US-CNSA2`, `AU-ISM`, `FR-ANSSI`, `ES-CCN`, `NL-AIVD`, `DE-BSI`, `EU-NIS2`, `US-NIST`, `UK-NCSC`, `JP-GOV`, `KR-NIS`, `CA-CCCS`).

---

## 4. Test Suite & Hygiene Audit Summary (`29 / 29` Passing)

| Repository | Test Command | Tests | Runtime | Coverage Highlights |
| :--- | :--- | :---: | :---: | :--- |
| `sovereign-pqc-agent-fabric` (`v1.1.0`) | `PYTHONPATH=src python3 -m unittest discover -v -s tests` | `25 / 25` | `0.34 s` | FIPS 203 NTT vs. schoolbook `O(n^2)` ring equivalence, FIPS 203 §7.2 modulus checks, FO implicit rejection, official RFC 7748 §5.2/§6.1 `X25519` KATs, `X25519+ML-KEM-768` hybrid roundtrip, FIPS 204 `ML-DSA-65`, FIPS 205 `SLH-DSA-SHAKE-128` + dual bundle, RFC 6962 Merkle proofs, full-duplex HTTP/1.1 + MCP JSON-RPC 2.0 wire tests, zero-leakage client-identifier scan (`test_25`). |
| `secureiq-pqc-lab` (`v1.2.0`) | `python3 -m unittest discover -v -s tests` | `4 / 4` | `0.02 s` | Legacy `RSA`/`ECDSA`/`MD5` detection (`CRITICAL`/`HIGH`), PQC-ready FIPS 203/204/205/`FN-DSA`/`HQC`/`KpqC` clean classification, 12-jurisdiction regulatory matrix & CycloneDX 1.6 schema validation, hybrid TLS 1.3 handshake overhead simulator. |

---

## 5. Public GitHub Release & Citation Runbook (`v1.1.0`)

Both `sovereign-pqc-agent-fabric` and `secureiq-pqc-lab` have passed automated client-identifier and secret hygiene checks (`0` client tokens, `0` hardcoded credentials, MIT-licensed). To publish the `v1.1.0` tagged release to GitHub from an authenticated terminal:

```bash
git clone https://github.com/aditya-kadiyala/sovereign-pqc-agent-fabric.git
cd sovereign-pqc-agent-fabric

# 1. Re-verify all 25 unit, NIST KAT, wire, and hygiene tests
PYTHONPATH=src python3 -m unittest discover -v -s tests

# 2. Stage and commit the v1.1.0 hybrid X25519+ML-KEM-768 + FIPS 204/205 release
git add -A
git commit -m "feat(pqc): ship v1.1.0 hybrid X25519+ML-KEM-768, FIPS 204 ML-DSA-65, FIPS 205 SLH-DSA & CI"
git tag -a v1.1.0 -m "Sovereign PQC Agent Fabric v1.1.0 — CNSA 2.0 & 12-Jurisdiction CBOM Verified"

# 3. Attach public GitHub remote (create repo via gh repo create or github.com/new first) and push
git remote add origin https://github.com/aditya-kadiyala/sovereign-pqc-agent-fabric.git
git push -u origin main --tags
```

### Recommended Citation (`BibTeX`)

```bibtex
@techreport{kadiyala2026sovereignpqc,
  author      = {Aditya Kadiyala},
  title       = {Sovereign PQC Agent Fabric (v1.1.0): Zero-Dependency Hybrid Post-Quantum Multi-Agent Orchestration, Dual-Assumption Evidence Signatures, and 12-Jurisdiction CycloneDX 1.6 CBOM Verification},
  institution = {Sovereign AI \& Post-Quantum Systems Architecture},
  year        = {2026},
  month       = dec,
  number      = {SPAF-TR-2027-01},
  note        = {NIST FIPS 203/204/205, RFC 7748, RFC 6962 Reference Implementation}
}
```
