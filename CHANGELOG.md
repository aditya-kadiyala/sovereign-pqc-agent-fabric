# Changelog

## [1.2.0] - 2026-12-26
### Added
- **Integrated CycloneDX 1.6 `CBOM` & 12-Jurisdiction Regulatory Compliance Engine (`cbom.py`)**: Zero-dependency source/config cryptographic scanner evaluating findings against `US-CNSA2`, `FR-ANSSI`, `IN-CII`, `SG-MAS`, `AU-ASD`, `DE-BSI`, `EU-NIS2`, `US-NIST`, `UK-NCSC`, `JP-GOV`, `KR-NIS`, and `CA-CCCS`.
- **CLI & Wire Endpoints**: Added `sovereign-fabric --cbom <path> [--cbom-jurisdiction CODE]` and `POST /v1/cbom/scan` (`29/29` automated unit, KAT, wire, CBOM & hygiene tests passing).

## [1.1.0] - 2026-12-26
### Added
- **NIST FIPS 203 §7.2 Encapsulation Key Validation**: Strict `ByteDecode_12` `< q = 3329` modulus check and round-trip canonical encoding check on all `ML-KEM-768` public keys.
- **RFC 7748 `X25519` & Composite `X25519MLKEM768HybridKEM`**: Pure-Python constant-structure Curve25519 Montgomery ladder verified against IETF RFC 7748 §5.2 & §6.1 KAT vectors and combined via `SHA3-256`.
- **Dual-Assumption Post-Quantum Signatures (`pqc_signatures.py`)**: Pure-Python + `liboqs`-pluggable `MLDSA65Signer` (`FIPS 204` 8-layer NTT over `Z_8380417[X]/(X^256+1)`) and `SLHDSAShake128Signer` (`FIPS 205` stateless `WOTS+`/`FORS`/hypertree) unified in `DualPQCEvidenceSigner`.
- **CI & Automated Hygiene Guard**: GitHub Actions matrix (`Python 3.11–3.13`) and `25/25` unit, KAT, and zero-leakage regression tests.

## [1.0.0] - 2026-12-15
### Added
- Initial `StateGraph` engine, `MCPToolRegistry` JSON-RPC 2.0 server, `MLKEM768Engine`, `AuditLedger` RFC 6962 Merkle chain, and `AsyncHTTPFabricServer`.
