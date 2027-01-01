# Changelog

## [1.5.0] - 2027-01-01
### Added
- **Cross-Carrier Composition Policy & Provenance Taint Engine (`cross_carrier_taint.py`)**: Defends multi-agent harnesses against `CrossCraft` cross-carrier composition attacks (`arXiv:2612.41397`), tracking provenance across `MCP_TOOL`, `SKILL_INSTRUCTION`, `MEMORY_RECALL`, `TRUSTED_USER`, and `SYSTEM_POLICY`, blocking unapproved cross-carrier flows into `network_exfil`, `shell_exec`, `credential_read`, and `memory_poison_write`, and emitting canonical JSON audit records signed with `ML-DSA-87` and appended to RFC 6962 Merkle `AuditLedger` chains.
- **Multimodal Steganographic Sanitizer & Perceptual Re-Tokenizer Gate (`multimodal_sanitizer.py`)**: Defends VLM gateways against covert SVG/raster collusion (*Hidden in the Picture*, `arXiv:2612.46990`; *Splice*, `arXiv:2612.50862`) via deterministic SVG comment/script/foreignObject/invisible-node stripping + coordinate/RGB quantization and 2D/3D/PPM/palette LSB scrubbing (`PSNR > 42.1 dB > 38 dB` bound) with Westfeld-Pfitzmann Pairs-of-Values chi-square steganalysis.
- **Dec 30, 2026 USG 5-Agency (`ODNI`, `ONCD`, `NSA`, `CISA`, `NIST`) PQC Cliff & `Jan 1, 2027` `CNSA 2.0` Day-1 `CBOM` Auditor (`cbom.py`)**: Added `evaluate_usg_dec2026_pqc_cliff` and additive CycloneDX 1.6 `CBOM` properties (`45/45` unit, KAT, wire, taint, stego & CBOM tests passing).

## [1.4.0] - 2026-12-26
### Added
- **Strict NSA `CNSA 2.0` Category-5 Engines**: Pure-Python `MLKEM1024Engine` (`k=4, ek=1568B, dk=3168B, ct=1568B`), `MLDSA87Signer` (`k=8, l=7`), and `--cnsa2-strict` CLI workflow (`34/34` tests).

## [1.3.0] - 2026-12-26
### Added
- **16-Jurisdiction Global PQC `CBOM` Matrix**: Expanded sovereign PQC regulatory mandates to 16 countries plus APAC `SM2`/`NGCC`/`KpqC` detection.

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
