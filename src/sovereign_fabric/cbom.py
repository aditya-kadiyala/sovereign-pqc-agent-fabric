"""Zero-Dependency CycloneDX 1.6 Cryptographic Bill of Materials (CBOM), 16-Jurisdiction
PQC Compliance Engine & Dec 30, 2026 USG 5-Agency (`ODNI`, `ONCD`, `NSA`, `CISA`, `NIST`)
PQC Deprecation Cliff / `Jan 1, 2027` `CNSA 2.0` Day-1 Auditor.

Scans repositories, source trees, and TLS/service configurations for quantum-vulnerable
asymmetric primitives (RSA, ECDSA, ECDH, SM2/SM9, classical Ed25519/X25519/Ed448, FFDH,
DSA, pairing curves), broken classical digests (MD5, SHA-1), deprecated transport protocols
(TLS 1.0/1.1), and NIST/allied/APAC post-quantum primitives (FIPS 203 ML-KEM, FIPS 204 ML-DSA,
FIPS 205 SLH-DSA, SP 800-208 LMS/XMSS, draft FIPS 206 FN-DSA/FALCON, HQC, FrodoKEM,
Classic McEliece, KpqC SMAUG-T/HAETAE, NGCC Aigis/LAC).
"""

from __future__ import annotations

import hashlib
import pathlib
import re
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from typing import Any

USG_5_AGENCIES: tuple[str, ...] = ("ODNI", "ONCD", "NSA", "CISA", "NIST")


@dataclass(frozen=True, slots=True)
class CryptoFinding:
    """Single detected cryptographic primitive occurrence in source or configuration."""

    rule_id: str
    algorithm: str
    primitive_class: str
    quantum_vulnerable: bool
    nist_ir8547_deadline: str
    severity: str
    file_path: str
    line_number: int
    line_excerpt: str
    recommended_pqc_replacement: str


@dataclass(frozen=True, slots=True)
class PQCJurisdictionMandate:
    """Verified sovereign post-quantum cryptography regulatory cutoff."""

    code: str
    jurisdiction: str
    authority_and_directive: str
    critical_cutoff_date: str
    full_disallowance_date: str
    hybrid_required: bool


GLOBAL_PQC_MANDATES: tuple[PQCJurisdictionMandate, ...] = (
    PQCJurisdictionMandate(
        "US-CNSA2", "United States (NSS)", "NSA CNSA 2.0 New Acquisition Gate",
        "2027-01-01", "2033-12-31", False,
    ),
    PQCJurisdictionMandate(
        "FR-ANSSI", "France (OIV / Security Visa)", "ANSSI Post-Quantum Qualification Rules",
        "2027-01-01", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "IN-CII", "India (Critical Info Infrastructure)", "DST/TEC May 2026 Roadmap & TEC 910018:2025",
        "2029-12-31", "2033-12-31", True,
    ),
    PQCJurisdictionMandate(
        "SG-MAS", "Singapore (Tier-1 CII & DSIB Banks)", "CSA Quantum-Safe Handbook & MAS TRM Schedule",
        "2029-12-31", "2034-12-31", True,
    ),
    PQCJurisdictionMandate(
        "AU-ASD", "Australia (Commonwealth & SoNS)", "ASD Information Security Manual (ISM)",
        "2030-12-31", "2030-12-31", True,
    ),
    PQCJurisdictionMandate(
        "DE-BSI", "Germany (KRITIS & Federal)", "BSI TR-02102-1 (v2026-01) & NIS2 Guideline",
        "2030-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "EU-NIS2", "European Union (High-Risk Sectors)", "NIS Cooperation Group EU Coordinated PQC Roadmap",
        "2030-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "ES-CCN", "Spain (National Security)", "CCN-STIC National Cryptologic Transition Guide",
        "2030-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "NL-AIVD", "Netherlands (State & CNI)", "AIVD / NBV & NCSC-NL PQC Migration Handbook",
        "2030-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "US-NIST", "United States (Federal Civilian)", "NIST IR 8547 / Dec 30, 2026 USG 5-Agency CSRC Overhaul",
        "2030-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "CN-OSCCA", "China (Commercial Crypto & CNI)", "OSCCA Commercial Crypto Regs & NGCC PQC + QKD Dual-Track",
        "2030-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "TW-NICS", "Taiwan (Govt & Semiconductor CNI)", "MODA / NICS National PQC Transition Master Plan",
        "2030-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "UK-NCSC", "United Kingdom (CNI & Enterprise)", "NCSC March 2025 PQC Migration Timelines",
        "2031-03-31", "2035-03-31", True,
    ),
    PQCJurisdictionMandate(
        "JP-GOV", "Japan (Priority Government Systems)", "Digital Agency PQC Task Force (Dec 25, 2026) & CRYPTREC",
        "2031-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "KR-NIS", "South Korea (Critical & State Systems)", "NIS / MSIT National PQC Master Plan & KpqC",
        "2031-12-31", "2035-12-31", True,
    ),
    PQCJurisdictionMandate(
        "CA-CCCS", "Canada (High-Priority Federal)", "CCCS ITSM.40.001 & TBS SPIN Directive",
        "2031-12-31", "2035-12-31", True,
    ),
)


_RULES: tuple[tuple[str, str, str, bool, str, str, str, re.Pattern[str]], ...] = (
    (
        "CBOM-ASYM-RSA",
        "RSA",
        "asymmetric-encryption-or-signature",
        True,
        "2027-01-01 (US CNSA 2.0) | 2028-12-31 (USG Dec-2026 Deprecation) | 2030-12-31 (NIST IR 8547)",
        "HIGH",
        "ML-KEM-1024 (FIPS 203) for KEX / ML-DSA-87 (FIPS 204) or SLH-DSA (FIPS 205) for signatures",
        re.compile(
            r"\b(?:rsa\.generate_private_key|RSA_generate_key|BEGIN RSA PRIVATE KEY|"
            r"RSA-1024|RSA-2048|RSA-3072|RSA-4096|RS256|RS384|RS512)\b"
        ),
    ),
    (
        "CBOM-ASYM-ECC",
        "ECDSA/ECDH/SM2",
        "elliptic-curve-asymmetric",
        True,
        "IMMEDIATE / 2027-12-31 Disallowed (<384-bit USG Dec-2026 Cliff) | 2028-12-31 (P-384)",
        "HIGH",
        "X25519+ML-KEM-1024 hybrid KEM or ML-DSA-87 + SLH-DSA dual signatures",
        re.compile(
            r"\b(?:ec\.generate_private_key|SECP256R1|SECP384R1|secp256r1|secp384r1|"
            r"P-256(?!\+ML-KEM)|P-384(?!\+ML-KEM)|prime256v1|secp256k1|ES256|ES384|"
            r"ECDHE-RSA|ECDHE-ECDSA|SM2_encrypt|SM2_sign|GM_SM2|SM9_sign|BN254|BLS12-381|alt_bn128)\b"
        ),
    ),
    (
        "CBOM-ASYM-ED25519",
        "Ed25519/X25519-Classical",
        "edwards-or-montgomery-curve",
        True,
        "IMMEDIATE / 2027-12-31 Disallowed (Ed25519/X25519 standalone) | 2028-12-31 (Ed448)",
        "MEDIUM",
        "X25519+ML-KEM-1024 Hybrid KEM (KEX) or ML-DSA-87 (Signatures)",
        re.compile(
            r"\b(?:Ed25519PrivateKey|X25519PrivateKey|Ed448PrivateKey|Ed448|X448|ssh-ed25519)\b"
        ),
    ),
    (
        "CBOM-ASYM-DH-DSA",
        "FFDH/DSA",
        "finite-field-discrete-log",
        True,
        "IMMEDIATE / 2027-12-31 Disallowed (DSA & DH<3072 per USG Dec-2026 Cliff)",
        "HIGH",
        "ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)",
        re.compile(
            r"\b(?:dh\.generate_parameters|dsa\.generate_private_key|DHE-RSA|DH-1024|DH-2048|ffdhe2048)\b"
        ),
    ),
    (
        "CBOM-HASH-WEAK",
        "MD5/SHA-1",
        "broken-classical-digest",
        False,
        "IMMEDIATE (Collision-broken)",
        "CRITICAL",
        "SHA-256 / SHA-3-256 / SHAKE-256 (FIPS 180-4 / FIPS 202)",
        re.compile(
            r"\b(?:hashlib\.md5|hashlib\.sha1|crypto\.createHash\(['\"](?:md5|sha1)['\"]\)|MD5\.Create|SHA1\.Create)\b"
        ),
    ),
    (
        "CBOM-TLS-LEGACY",
        "TLS-1.0/1.1",
        "deprecated-transport-protocol",
        True,
        "IMMEDIATE (RFC 8996 deprecated + HNDL exposed)",
        "CRITICAL",
        "TLS 1.3 with X25519+ML-KEM-1024 key share",
        re.compile(r"\b(?:TLSv1_0|TLSv1_1|PROTOCOL_TLSv1\b|PROTOCOL_TLSv1_1)\b"),
    ),
    (
        "CBOM-PQC-READY",
        "NIST-and-Allied-PQC-Standards",
        "post-quantum-cryptography",
        False,
        "COMPLIANT (CNSA 2.0 Jan 1, 2027 Live / FIPS 203/204/205 / SP 800-208)",
        "INFO",
        "Compliant post-quantum or hybrid primitive",
        re.compile(
            r"(?:X25519\+ML-KEM-1024|X25519\+ML-KEM-768|P-384\+ML-KEM-1024|"
            r"\b(?:ML-KEM-512|ML-KEM-768|ML-KEM-1024|ML-DSA-44|ML-DSA-65|ML-DSA-87|"
            r"SLH-DSA-SHAKE-128|SLH-DSA-SHAKE-128s|SLH-DSA-SHAKE-256s|SLH-DSA-SHA2-128s|"
            r"SLH-DSA-SHA2-256s|SLH-DSA|HSS-LMS|LMS|XMSSMT|XMSS|"
            r"FN-DSA-512|FN-DSA-1024|FALCON-512|FALCON-1024|"
            r"HQC-128|HQC-192|HQC-256|X25519-ML-KEM-1024|X25519MLKEM1024|"
            r"SecP384r1MLKEM1024|X25519-ML-KEM-768|X25519MLKEM768|"
            r"FrodoKEM-976|FrodoKEM-1344|Classic-McEliece|SMAUG-T|HAETAE|Aigis-Enc|Aigis-Sig|LAC-256)\b)"
        ),
    ),
)

_CNSA2_LIVE_RE = re.compile(
    r"(?:X25519(?:\+|-|_)?ML-?KEM-?1024|SecP384r1(?:\+|-|_)?ML-?KEM-?1024|"
    r"P-384(?:\+|-|_)?ML-?KEM-?1024|"
    r"\b(?:ML-KEM-1024|ML-DSA-87|SLH-DSA(?:-[A-Za-z0-9]+)*|HSS-LMS|LMS|XMSSMT|XMSS)\b)",
    re.IGNORECASE,
)

_FIPS_PQC_CAT1_3_RE = re.compile(
    r"(?:X25519(?:\+|-|_)?ML-?KEM-?768|SecP256r1(?:\+|-|_)?ML-?KEM-?768|"
    r"\b(?:ML-KEM-512|ML-KEM-768|ML-DSA-44|ML-DSA-65|FN-DSA-512|FN-DSA-1024|"
    r"FALCON-512|FALCON-1024|HQC-128|HQC-192|HQC-256|FrodoKEM-976|FrodoKEM-1344|"
    r"Classic-McEliece|SMAUG-T|HAETAE|Aigis-Enc|Aigis-Sig|LAC-256)\b)",
    re.IGNORECASE,
)

_BROKEN_IMMEDIATE_RE = re.compile(
    r"\b(?:hashlib\.md5|hashlib\.sha1|MD5|SHA-1|SHA1|TLSv1_0|TLSv1_1|PROTOCOL_TLSv1)\b",
    re.IGNORECASE,
)

_CLIFF_2027_SUB384_DSA_DH_PAIRING_RE = re.compile(
    r"(?:\b(?:P-192|P-224|P-256|secp192r1|secp224r1|secp256r1|prime256v1|secp256k1|"
    r"ES256|ES256K|Ed25519|Ed25519PrivateKey|X25519|X25519PrivateKey|ssh-ed25519|"
    r"SM2_encrypt|SM2_sign|GM_SM2|SM2|SM9_sign|SM9|"
    r"BN254|BN-254|alt_bn128|BLS12-381|BLS12_381|BLS12-377|MNT4|MNT6|pairing|"
    r"dsa\.generate_private_key|dh\.generate_parameters|DHE-RSA|FFDH|"
    r"DH-1024|DH-1536|DH-2048|ffdhe2048|modp1024|modp1536|modp2048|RSA-1024)\b|"
    r"(?<!ML-)(?<!SLH-)(?<!FN-)(?<!EC)\bDSA(?:-\d+)?\b)",
    re.IGNORECASE,
)

_CLIFF_2028_RSA_P384_ED448_RE = re.compile(
    r"\b(?:RSA-2048|RSA-3072|RSA-4096|RSA_generate_key|rsa\.generate_private_key|"
    r"BEGIN RSA PRIVATE KEY|RS256|RS384|RS512|PS256|PS384|PS512|ECDHE-RSA|RSA|"
    r"P-384|P-521|secp384r1|secp521r1|ES384|ES512|Ed448|Ed448PrivateKey|X448|"
    r"DH-3072|DH-4096|ffdhe3072|ffdhe4096)\b",
    re.IGNORECASE,
)

_SCAN_EXTENSIONS = {
    ".py", ".go", ".java", ".ts", ".tsx", ".js", ".c", ".cpp", ".h", ".rs",
    ".yaml", ".yml", ".json", ".toml", ".conf", ".cfg", ".pem", ".env.example",
}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build"}
_SELF_SKIP_FILES = {"cbom.py", "cbom_scanner.py"}


def _resolve_ref_date(as_of: str | date | None) -> date:
    if isinstance(as_of, str):
        return date.fromisoformat(as_of)
    if isinstance(as_of, date):
        return as_of
    return datetime.now(timezone.utc).date()


def scan_path_for_cbom(target: str | pathlib.Path) -> list[CryptoFinding]:
    """Recursively scan a file or directory for classical and post-quantum cryptographic usage."""
    root = pathlib.Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"CBOM scan target does not exist: {target}")
    files: list[pathlib.Path] = [root] if root.is_file() else []
    if root.is_dir():
        for p in sorted(root.rglob("*")):
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and p.suffix.lower() in _SCAN_EXTENSIONS:
                files.append(p)

    findings: list[CryptoFinding] = []
    base = root if root.is_dir() else root.parent
    for fp in files:
        if fp.name in _SELF_SKIP_FILES or (
            root.is_dir() and fp.name in {"test_fabric.py", "test_secureiq_lab.py"}
        ):
            continue
        try:
            lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:  # noqa: BLE001
            continue
        rel = str(fp.relative_to(base)).replace("\\", "/")
        for idx, line in enumerate(lines, 1):
            for rule_id, alg, pclass, q_vuln, deadline, sev, repl, regex in _RULES:
                if regex.search(line):
                    findings.append(
                        CryptoFinding(
                            rule_id=rule_id,
                            algorithm=alg,
                            primitive_class=pclass,
                            quantum_vulnerable=q_vuln,
                            nist_ir8547_deadline=deadline,
                            severity=sev,
                            file_path=rel,
                            line_number=idx,
                            line_excerpt=line.strip()[:160],
                            recommended_pqc_replacement=repl,
                        )
                    )
    return findings


def classify_usg_dec2026_primitive(
    item: CryptoFinding | str | dict[str, Any],
    *,
    as_of: str | date | None = None,
) -> dict[str, Any]:
    """Classify a single primitive or `CryptoFinding` under the Dec 30, 2026 USG 5-Agency PQC Cliff."""
    ref_date = _resolve_ref_date(as_of)

    if isinstance(item, CryptoFinding):
        probe_text = item.line_excerpt if item.line_excerpt.strip() else item.algorithm
        label = item.line_excerpt or item.algorithm
        rule_id = item.rule_id
    elif isinstance(item, dict):
        excerpt = str(item.get("line_excerpt", "")).strip()
        alg_or_name = str(item.get("algorithm") or item.get("name") or "").strip()
        probe_text = excerpt if excerpt else alg_or_name
        label = alg_or_name or excerpt
        rule_id = str(item.get("rule_id", ""))
    else:
        probe_text = str(item)
        label = probe_text
        rule_id = ""

    m_cnsa2 = _CNSA2_LIVE_RE.search(probe_text)
    if m_cnsa2 and rule_id not in {"CBOM-HASH-WEAK", "CBOM-TLS-LEGACY"}:
        return {
            "input": label,
            "matched_primitive": m_cnsa2.group(0),
            "cliff_status": "COMPLIANT_CNSA_2_0_LIVE",
            "disallowance_tier": "COMPLIANT_CNSA_2_0_LIVE",
            "effective_deprecation_date": "NONE",
            "disallowance_date": "NONE",
            "days_until_disallowance": None,
            "is_currently_disallowed": False,
            "cnsa2_nss_compliant": True,
            "nist_quantum_security_level": 5,
            "required_remediation": "None — compliant with Jan 1, 2027 NSA CNSA 2.0 NSS mandate.",
        }

    m_pqc = _FIPS_PQC_CAT1_3_RE.search(probe_text)
    if m_pqc and rule_id not in {"CBOM-HASH-WEAK", "CBOM-TLS-LEGACY"}:
        return {
            "input": label,
            "matched_primitive": m_pqc.group(0),
            "cliff_status": "COMPLIANT_FIPS_PQC_CAT1_3",
            "disallowance_tier": "ALLOWED_CIVILIAN_UPGRADE_TO_CNSA2_CAT5_FOR_NSS",
            "effective_deprecation_date": "NONE",
            "disallowance_date": "NONE",
            "days_until_disallowance": None,
            "is_currently_disallowed": False,
            "cnsa2_nss_compliant": False,
            "nist_quantum_security_level": 3,
            "required_remediation": "Upgrade to ML-KEM-1024 / ML-DSA-87 for strict NSA CNSA 2.0 NSS workloads.",
        }

    m_broken = _BROKEN_IMMEDIATE_RE.search(probe_text)
    if rule_id in {"CBOM-HASH-WEAK", "CBOM-TLS-LEGACY"} or m_broken:
        matched_tok = m_broken.group(0) if m_broken else (label or rule_id)
        return {
            "input": label,
            "matched_primitive": matched_tok,
            "cliff_status": "DISALLOWED_IMMEDIATELY",
            "disallowance_tier": "DISALLOWED_IMMEDIATELY",
            "effective_deprecation_date": "2026-12-30",
            "disallowance_date": "2026-12-30",
            "days_until_disallowance": min(0, (date(2026, 12, 30) - ref_date).days),
            "is_currently_disallowed": True,
            "cnsa2_nss_compliant": False,
            "nist_quantum_security_level": 0,
            "required_remediation": "Replace immediately with SHA-256/SHA-3/SHAKE-256 and TLS 1.3 + X25519+ML-KEM-1024.",
        }

    m_2027 = _CLIFF_2027_SUB384_DSA_DH_PAIRING_RE.search(probe_text)
    if m_2027:
        disallow_dt = date(2027, 12, 31)
        days_left = (disallow_dt - ref_date).days
        return {
            "input": label,
            "matched_primitive": m_2027.group(0),
            "cliff_status": "DEPRECATED_IMMEDIATELY",
            "disallowance_tier": "DISALLOWED_AFTER_2027-12-31",
            "effective_deprecation_date": "2026-12-30",
            "disallowance_date": "2027-12-31",
            "days_until_disallowance": days_left,
            "is_currently_disallowed": ref_date > disallow_dt,
            "cnsa2_nss_compliant": False,
            "nist_quantum_security_level": 0,
            "required_remediation": (
                "Deprecated immediately (Dec 30, 2026 USG 5-Agency overhaul) and disallowed after "
                "2027-12-31; migrate to ML-KEM-1024 / X25519+ML-KEM-1024 or ML-DSA-87 / SLH-DSA."
            ),
        }

    m_2028 = _CLIFF_2028_RSA_P384_ED448_RE.search(probe_text)
    if m_2028 or rule_id == "CBOM-ASYM-RSA":
        dep_dt = date(2028, 12, 31)
        disallow_dt = date(2030, 12, 31)
        matched_tok = m_2028.group(0) if m_2028 else "RSA"
        return {
            "input": label,
            "matched_primitive": matched_tok,
            "cliff_status": "DEPRECATED_AFTER_2028-12-31",
            "disallowance_tier": "DEPRECATED_AFTER_2028-12-31",
            "effective_deprecation_date": "2028-12-31",
            "disallowance_date": "2030-12-31",
            "days_until_deprecation": (dep_dt - ref_date).days,
            "days_until_disallowance": (disallow_dt - ref_date).days,
            "is_currently_disallowed": ref_date > disallow_dt,
            "cnsa2_nss_compliant": False,
            "nist_quantum_security_level": 0,
            "required_remediation": (
                "Deprecated after 2028-12-31 under USG Dec-2026 CSRC schedule; transition to "
                "ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204) / SLH-DSA (FIPS 205)."
            ),
        }

    if rule_id in {"CBOM-ASYM-ECC", "CBOM-ASYM-ED25519", "CBOM-ASYM-DH-DSA"}:
        disallow_dt = date(2027, 12, 31)
        return {
            "input": label,
            "matched_primitive": label,
            "cliff_status": "DEPRECATED_IMMEDIATELY",
            "disallowance_tier": "DISALLOWED_AFTER_2027-12-31",
            "effective_deprecation_date": "2026-12-30",
            "disallowance_date": "2027-12-31",
            "days_until_disallowance": (disallow_dt - ref_date).days,
            "is_currently_disallowed": ref_date > disallow_dt,
            "cnsa2_nss_compliant": False,
            "nist_quantum_security_level": 0,
            "required_remediation": "Migrate immediately off <384-bit ECC/DH/DSA before 2027-12-31 disallowance.",
        }

    return {
        "input": label,
        "matched_primitive": label,
        "cliff_status": "UNCLASSIFIED_REVIEW_REQUIRED",
        "disallowance_tier": "REVIEW_REQUIRED",
        "effective_deprecation_date": "UNKNOWN",
        "disallowance_date": "UNKNOWN",
        "days_until_disallowance": None,
        "is_currently_disallowed": False,
        "cnsa2_nss_compliant": False,
        "nist_quantum_security_level": 0,
        "required_remediation": "Verify cryptographic primitive against NIST CSRC Dec 30, 2026 schedule.",
    }


def evaluate_usg_dec2026_pqc_cliff(
    findings_or_primitives: Sequence[CryptoFinding | str | dict[str, Any]] | CryptoFinding | str,
    *,
    as_of: str | date | None = None,
) -> dict[str, Any]:
    """Audit findings or primitive names against the Dec 30, 2026 USG 5-Agency PQC Cliff & CNSA 2.0 Day-1 Gate."""
    ref_date = _resolve_ref_date(as_of)
    if isinstance(findings_or_primitives, (str, CryptoFinding)):
        items: list[CryptoFinding | str | dict[str, Any]] = [findings_or_primitives]
    else:
        items = list(findings_or_primitives)

    evaluated = [classify_usg_dec2026_primitive(item, as_of=ref_date) for item in items]

    imm_dep_count = sum(1 for r in evaluated if r["cliff_status"] == "DEPRECATED_IMMEDIATELY")
    disallow_2027_count = sum(
        1 for r in evaluated if r["disallowance_tier"] == "DISALLOWED_AFTER_2027-12-31"
    )
    dep_2028_count = sum(
        1 for r in evaluated if r["cliff_status"] == "DEPRECATED_AFTER_2028-12-31"
    )
    broken_now_count = sum(
        1 for r in evaluated if r["cliff_status"] == "DISALLOWED_IMMEDIATELY"
    )
    cnsa2_live_count = sum(
        1 for r in evaluated if r["cliff_status"] == "COMPLIANT_CNSA_2_0_LIVE"
    )
    pqc_cat13_count = sum(
        1 for r in evaluated if r["cliff_status"] == "COMPLIANT_FIPS_PQC_CAT1_3"
    )

    if broken_now_count > 0 or any(r["is_currently_disallowed"] for r in evaluated):
        overall = "NON_COMPLIANT_DISALLOWED_ACTIVE"
    elif imm_dep_count > 0:
        overall = "URGENT_2027_12_31_DISALLOWANCE_CLIFF"
    elif dep_2028_count > 0:
        overall = "TRANSITIONAL_DEPRECATED_AFTER_2028_12_31"
    elif evaluated and all(r["cnsa2_nss_compliant"] for r in evaluated):
        overall = "COMPLIANT_CNSA_2_0_LIVE"
    elif evaluated and all(
        r["cliff_status"] in {"COMPLIANT_CNSA_2_0_LIVE", "COMPLIANT_FIPS_PQC_CAT1_3"}
        for r in evaluated
    ):
        overall = "COMPLIANT_FEDERAL_PQC_HYBRID"
    else:
        overall = "COMPLIANT_NO_VULNERABLE_PRIMITIVES"

    return {
        "policy_id": "USG-5AGENCY-DEC2026-CSRC-CNSA2-DAY1",
        "agencies": list(USG_5_AGENCIES),
        "directive_date": "2026-12-30",
        "cnsa2_exclusivity_gate": "2027-01-01",
        "as_of": ref_date.isoformat(),
        "cnsa2_day1_active": ref_date >= date(2027, 1, 1),
        "evaluations": evaluated,
        "summary": {
            "total_evaluated": len(evaluated),
            "disallowed_immediately_count": broken_now_count,
            "deprecated_immediately_count": imm_dep_count,
            "disallowed_after_2027_12_31_count": disallow_2027_count,
            "deprecated_after_2028_12_31_count": dep_2028_count,
            "cnsa2_live_compliant_count": cnsa2_live_count,
            "fips_pqc_cat1_3_compliant_count": pqc_cat13_count,
            "overall_posture": overall,
        },
    }


def evaluate_jurisdiction_compliance(
    findings: list[CryptoFinding],
    as_of: str | date | None = None,
    jurisdiction_filter: str = "ALL",
) -> list[dict[str, Any]]:
    """Evaluate detected crypto primitives against 16 global PQC regulatory cutoffs."""
    ref_date = _resolve_ref_date(as_of)
    vuln_count = sum(1 for f in findings if f.quantum_vulnerable)
    broken_hash_count = sum(1 for f in findings if f.rule_id == "CBOM-HASH-WEAK")
    code_filter = jurisdiction_filter.upper().strip()

    results: list[dict[str, Any]] = []
    for m in GLOBAL_PQC_MANDATES:
        if code_filter != "ALL" and m.code != code_filter:
            continue
        cutoff = date.fromisoformat(m.critical_cutoff_date)
        days_remaining = (cutoff - ref_date).days
        if vuln_count == 0 and broken_hash_count == 0:
            status = "COMPLIANT"
        elif broken_hash_count > 0 or days_remaining <= 0:
            status = "NON_COMPLIANT_OVERDUE"
        elif days_remaining <= 365:
            status = "URGENT_WITHIN_12M"
        else:
            status = "ACTION_REQUIRED_BEFORE_CUTOFF"

        results.append(
            {
                "code": m.code,
                "jurisdiction": m.jurisdiction,
                "authority_and_directive": m.authority_and_directive,
                "critical_cutoff_date": m.critical_cutoff_date,
                "full_disallowance_date": m.full_disallowance_date,
                "days_until_critical_cutoff": days_remaining,
                "hybrid_required": m.hybrid_required,
                "status": status,
                "quantum_vulnerable_findings": vuln_count,
            }
        )
    return results


def build_cyclonedx_cbom(
    target_name: str,
    findings: list[CryptoFinding],
    as_of: str | date | None = None,
    jurisdiction_filter: str = "ALL",
) -> dict[str, Any]:
    """Emit a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document."""
    usg_cliff = evaluate_usg_dec2026_pqc_cliff(findings, as_of=as_of)
    per_item_cliff = usg_cliff["evaluations"]

    components: list[dict[str, Any]] = []
    for i, (f, cliff_meta) in enumerate(zip(findings, per_item_cliff), 1):
        bom_ref = f"crypto-{i:04d}-" + hashlib.sha256(
            f"{f.rule_id}:{f.file_path}:{f.line_number}".encode("utf-8")
        ).hexdigest()[:12]
        comp_props = [
            {"name": "cbom:rule_id", "value": f.rule_id},
            {"name": "cbom:quantum_vulnerable", "value": str(f.quantum_vulnerable).lower()},
            {"name": "cbom:severity", "value": f.severity},
            {"name": "cbom:nist_ir8547_deadline", "value": f.nist_ir8547_deadline},
            {"name": "cbom:recommended_replacement", "value": f.recommended_pqc_replacement},
            {"name": "cbom:usg_dec2026_cliff_status", "value": cliff_meta["cliff_status"]},
            {"name": "cbom:usg_disallowance_tier", "value": cliff_meta["disallowance_tier"]},
            {
                "name": "cbom:cnsa2_nss_day1_compliant",
                "value": str(cliff_meta["cnsa2_nss_compliant"]).lower(),
            },
        ]
        if cliff_meta["days_until_disallowance"] is not None:
            comp_props.append(
                {
                    "name": "cbom:days_until_usg_disallowance",
                    "value": str(cliff_meta["days_until_disallowance"]),
                }
            )
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": f.algorithm,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": f.primitive_class,
                        "nistQuantumSecurityLevel": cliff_meta["nist_quantum_security_level"],
                    },
                },
                "evidence": {
                    "occurrences": [
                        {
                            "location": f.file_path,
                            "line": f.line_number,
                            "additionalContext": f.line_excerpt,
                        }
                    ]
                },
                "properties": comp_props,
            }
        )

    vuln_count = sum(1 for f in findings if f.quantum_vulnerable)
    pqc_count = sum(1 for f in findings if f.rule_id == "CBOM-PQC-READY")
    regulatory_matrix = evaluate_jurisdiction_compliance(
        findings, as_of=as_of, jurisdiction_filter=jurisdiction_filter
    )
    cliff_summary = usg_cliff["summary"]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"type": "application", "name": target_name},
            "properties": [
                {"name": "cbom:total_findings", "value": str(len(findings))},
                {"name": "cbom:quantum_vulnerable_findings", "value": str(vuln_count)},
                {"name": "cbom:pqc_ready_findings", "value": str(pqc_count)},
                {"name": "cbom:jurisdictions_evaluated", "value": str(len(regulatory_matrix))},
                {
                    "name": "cbom:usg_dec2026_deprecated_immediately",
                    "value": str(cliff_summary["deprecated_immediately_count"]),
                },
                {
                    "name": "cbom:usg_dec2026_deprecated_after_2028",
                    "value": str(cliff_summary["deprecated_after_2028_12_31_count"]),
                },
                {
                    "name": "cbom:cnsa2_day1_live_compliant",
                    "value": str(cliff_summary["cnsa2_live_compliant_count"]),
                },
                {
                    "name": "cbom:usg_dec2026_overall_posture",
                    "value": cliff_summary["overall_posture"],
                },
            ],
        },
        "components": components,
        "findings_summary": [asdict(f) for f in findings],
        "regulatory_compliance_matrix": regulatory_matrix,
        "usg_dec2026_pqc_cliff_audit": usg_cliff,
    }
