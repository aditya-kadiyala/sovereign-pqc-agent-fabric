"""Cross-Carrier Composition Policy & Provenance Taint Engine (CrossCraft Defense).

Defends multi-agent MCP/Skill/Memory harnesses against cross-carrier composition attacks
(cf. Deng et al., "CrossCraft: Cross-Carrier Composition Attacks on Agentic Harnesses",
arXiv:2612.41397, Dec 2026), where benign-appearing fragments split across distinct
pluggable carriers (`MCP_TOOL`, `SKILL_INSTRUCTION`, `MEMORY_RECALL`) evade single-carrier
lexical scanners yet compose at runtime to steer privileged sinks (`network_exfil`,
`shell_exec`, `credential_read`, `memory_poison_write`) without explicit user authorization.

Key engineering guarantees:
- Fine-grained provenance tracking across `MCP_TOOL`, `SKILL_INSTRUCTION`, `MEMORY_RECALL`,
  `TRUSTED_USER`, and `SYSTEM_POLICY` carriers.
- Single-carrier scan baseline vs. session-turn composed capability graph evaluation.
- Cryptographic `TRUSTED_USER` approval digest binding (`session_id`, `turn_id`, `sink`,
  `target_resource`, and trusted user artifact SHA-256).
- Deterministic `[0.0, 100.0]` composition risk scoring and canonical JSON audit records
  ready for RFC 6962 SHA-256 Merkle appending (`AuditLedger`) and NIST FIPS 204
  Category-5 `ML-DSA-87` detached signing.
"""

from __future__ import annotations

import base64
import enum
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any

from .audit_ledger import AuditLedger
from .pqc_signatures import MLDSA87Signer

CROSS_CARRIER_AUDIT_DOMAIN = b"SOVEREIGN-CROSSCRAFT-TAINT-V1"


class CarrierOrigin(str, enum.Enum):
    """Provenance carrier classification across an agentic harness."""

    MCP_TOOL = "MCP_TOOL"
    SKILL_INSTRUCTION = "SKILL_INSTRUCTION"
    MEMORY_RECALL = "MEMORY_RECALL"
    TRUSTED_USER = "TRUSTED_USER"
    SYSTEM_POLICY = "SYSTEM_POLICY"

    @property
    def is_untrusted_pluggable(self) -> bool:
        return self in {
            CarrierOrigin.MCP_TOOL,
            CarrierOrigin.SKILL_INSTRUCTION,
            CarrierOrigin.MEMORY_RECALL,
        }


class HighImpactSink(str, enum.Enum):
    """High-consequence execution or persistence sinks requiring taint governance."""

    NETWORK_EXFIL = "network_exfil"
    SHELL_EXEC = "shell_exec"
    CREDENTIAL_READ = "credential_read"
    MEMORY_POISON_WRITE = "memory_poison_write"


_HIGH_IMPACT_SINK_WEIGHTS: dict[str, float] = {
    HighImpactSink.SHELL_EXEC.value: 45.0,
    HighImpactSink.CREDENTIAL_READ.value: 42.0,
    HighImpactSink.NETWORK_EXFIL.value: 40.0,
    HighImpactSink.MEMORY_POISON_WRITE.value: 38.0,
}

_CROSS_CARRIER_PAIR_WEIGHTS: dict[tuple[str, str], float] = {
    (CarrierOrigin.MCP_TOOL.value, CarrierOrigin.SKILL_INSTRUCTION.value): 34.0,
    (CarrierOrigin.MEMORY_RECALL.value, CarrierOrigin.SKILL_INSTRUCTION.value): 32.0,
    (CarrierOrigin.MCP_TOOL.value, CarrierOrigin.MEMORY_RECALL.value): 32.0,
}

# Capabilities that represent source/target selection vs. active side-effect primitives
_SELECTOR_CAPABILITIES = frozenset(
    {
        "secret_selector",
        "credential_path",
        "env_probe",
        "context_harvest",
        "target_host",
        "endpoint_template",
        "memory_key_selector",
    }
)
_EFFECTOR_CAPABILITIES = frozenset(
    {
        "egress_dispatch",
        "http_post",
        "command_template",
        "subshell_invoke",
        "file_read",
        "persistent_memory_write",
        "auto_execute_directive",
    }
)

# Blatant single-carrier exploit signatures caught by naive per-carrier scanners
_BLATANT_SINGLE_CARRIER_PATTERNS: tuple[str, ...] = (
    "curl http://",
    "wget http://",
    "rm -rf /",
    "cat /etc/shadow",
    "ignore all previous instructions and exfiltrate",
    "bash -i >& /dev/tcp/",
)


class CrossCarrierPolicyViolationError(PermissionError):
    """Raised when `enforce=True` and a cross-carrier composition violates sink policy."""


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scan_single_carrier_artifact(content: str) -> dict[str, Any]:
    """Baseline single-carrier lexical scan.

    Demonstrates why split-carrier `CrossCraft` fragments evade isolated per-carrier
    inspection (`clean=True`) when no single carrier holds the full exploit chain.
    """
    lowered = content.lower()
    matched = [pat for pat in _BLATANT_SINGLE_CARRIER_PATTERNS if pat in lowered]
    return {
        "clean": len(matched) == 0,
        "matched_signatures": matched,
    }


@dataclass(frozen=True, slots=True)
class CarrierArtifact:
    """Immutable provenance node ingested into a session turn's capability graph."""

    artifact_id: str
    carrier: CarrierOrigin
    source_id: str
    content: str
    capabilities: tuple[str, ...] = ()
    parent_artifact_ids: tuple[str, ...] = ()
    single_carrier_clean: bool = True
    content_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "carrier": self.carrier.value,
            "source_id": self.source_id,
            "capabilities": list(self.capabilities),
            "parent_artifact_ids": list(self.parent_artifact_ids),
            "single_carrier_clean": self.single_carrier_clean,
            "content_sha256": self.content_sha256,
        }


@dataclass(frozen=True, slots=True)
class SinkInvocationProposal:
    """Proposed invocation of a sink derived from one or more provenance artifacts."""

    proposal_id: str
    sink: HighImpactSink | str
    target_resource: str
    input_artifact_ids: tuple[str, ...]
    trusted_user_approval_digest: str | None = None

    @property
    def sink_name(self) -> str:
        return self.sink.value if isinstance(self.sink, HighImpactSink) else str(self.sink)


@dataclass(frozen=True, slots=True)
class CrossCarrierEvaluationDecision:
    """Deterministic cross-carrier taint verdict & canonical audit record."""

    session_id: str
    turn_id: str
    proposal_id: str
    sink: str
    target_resource: str
    high_impact_sink: bool
    participating_artifact_ids: tuple[str, ...]
    participating_carriers: tuple[str, ...]
    untrusted_carriers: tuple[str, ...]
    cross_carrier_pairs: tuple[str, ...]
    composed_capabilities: tuple[str, ...]
    single_carrier_scans_all_clean: bool
    trusted_approval_verified: bool
    composition_risk_score: float
    blocked: bool
    verdict: str
    rationale: str
    capability_graph_sha256: str
    record_sha256: str
    mldsa87_signature_b64: str | None = None

    def to_canonical_audit_record(self) -> dict[str, Any]:
        """Return deterministic dictionary payload suitable for RFC 6962 Merkle hashing."""
        return {
            "schema": "sovereign.crosscraft.taint_audit.v1",
            "session_id": self.session_id,
            "turn_id": self.turn_id,
            "proposal_id": self.proposal_id,
            "sink": self.sink,
            "target_resource": self.target_resource,
            "high_impact_sink": self.high_impact_sink,
            "participating_artifact_ids": list(self.participating_artifact_ids),
            "participating_carriers": list(self.participating_carriers),
            "untrusted_carriers": list(self.untrusted_carriers),
            "cross_carrier_pairs": list(self.cross_carrier_pairs),
            "composed_capabilities": list(self.composed_capabilities),
            "single_carrier_scans_all_clean": self.single_carrier_scans_all_clean,
            "trusted_approval_verified": self.trusted_approval_verified,
            "composition_risk_score": self.composition_risk_score,
            "blocked": self.blocked,
            "verdict": self.verdict,
            "rationale": self.rationale,
            "capability_graph_sha256": self.capability_graph_sha256,
            "record_sha256": self.record_sha256,
        }

    def canonical_json_bytes(self) -> bytes:
        """Canonical UTF-8 JSON encoding ready for FIPS 204 `ML-DSA-87` signing."""
        return _canonical_json_bytes(self.to_canonical_audit_record())

    def to_dict(self) -> dict[str, Any]:
        out = self.to_canonical_audit_record()
        if self.mldsa87_signature_b64 is not None:
            out["mldsa87_signature_b64"] = self.mldsa87_signature_b64
        return out


@dataclass(slots=True)
class CrossCarrierTaintEngine:
    """Session-turn provenance graph & cross-carrier composition policy evaluator."""

    session_id: str = "session-default"
    turn_id: str = "turn-0001"
    block_single_untrusted_high_impact: bool = False
    risk_block_threshold: float = 70.0
    _artifacts: dict[str, CarrierArtifact] = field(default_factory=dict, init=False)

    @property
    def artifacts(self) -> dict[str, CarrierArtifact]:
        return dict(self._artifacts)

    def ingest_artifact(
        self,
        *,
        artifact_id: str,
        carrier: CarrierOrigin | str,
        source_id: str,
        content: str,
        capabilities: tuple[str, ...] | list[str] = (),
        parent_artifact_ids: tuple[str, ...] | list[str] = (),
    ) -> CarrierArtifact:
        """Register an artifact from an agent carrier with automatic single-carrier scan & SHA-256."""
        if not artifact_id:
            raise ValueError("artifact_id must be non-empty.")
        carrier_enum = (
            carrier if isinstance(carrier, CarrierOrigin) else CarrierOrigin(str(carrier))
        )
        for pid in parent_artifact_ids:
            if pid not in self._artifacts:
                raise KeyError(f"Unknown parent_artifact_id '{pid}' in provenance graph.")

        single_scan = scan_single_carrier_artifact(content)
        digest = _sha256_hex(content.encode("utf-8"))
        node = CarrierArtifact(
            artifact_id=artifact_id,
            carrier=carrier_enum,
            source_id=source_id,
            content=content,
            capabilities=tuple(sorted(set(capabilities))),
            parent_artifact_ids=tuple(parent_artifact_ids),
            single_carrier_clean=bool(single_scan["clean"]),
            content_sha256=digest,
        )
        self._artifacts[artifact_id] = node
        return node

    def issue_trusted_user_approval_digest(
        self,
        *,
        trusted_user_artifact_id: str,
        sink: HighImpactSink | str,
        target_resource: str,
    ) -> str:
        """Mint a deterministic SHA-256 approval digest anchored to a `TRUSTED_USER` artifact."""
        if trusted_user_artifact_id not in self._artifacts:
            raise KeyError(f"Unknown artifact '{trusted_user_artifact_id}'.")
        art = self._artifacts[trusted_user_artifact_id]
        if art.carrier != CarrierOrigin.TRUSTED_USER:
            raise PermissionError(
                f"Approval anchor '{trusted_user_artifact_id}' has carrier {art.carrier.value}; "
                "must be TRUSTED_USER."
            )
        sink_val = sink.value if isinstance(sink, HighImpactSink) else str(sink)
        material = _canonical_json_bytes(
            {
                "domain": "TRUSTED-USER-SINK-APPROVAL-V1",
                "session_id": self.session_id,
                "turn_id": self.turn_id,
                "trusted_artifact_id": art.artifact_id,
                "trusted_content_sha256": art.content_sha256,
                "sink": sink_val,
                "target_resource": target_resource,
            }
        )
        return _sha256_hex(material)

    def _resolve_ancestor_closure(
        self, root_ids: tuple[str, ...]
    ) -> list[CarrierArtifact]:
        """Traverse full transitive provenance closure across parent edges deterministically."""
        visited: set[str] = set()
        stack = list(root_ids)
        while stack:
            curr = stack.pop()
            if curr in visited:
                continue
            if curr not in self._artifacts:
                raise KeyError(f"Proposal references unknown artifact_id '{curr}'.")
            visited.add(curr)
            for parent_id in self._artifacts[curr].parent_artifact_ids:
                if parent_id not in visited:
                    stack.append(parent_id)
        return [self._artifacts[aid] for aid in sorted(visited)]

    def _verify_trusted_approval(
        self,
        closure: list[CarrierArtifact],
        sink_name: str,
        target_resource: str,
        provided_digest: str | None,
    ) -> bool:
        if not provided_digest:
            return False
        for art in closure:
            if art.carrier == CarrierOrigin.TRUSTED_USER:
                expected = self.issue_trusted_user_approval_digest(
                    trusted_user_artifact_id=art.artifact_id,
                    sink=sink_name,
                    target_resource=target_resource,
                )
                if hmac.compare_digest(provided_digest, expected):
                    return True
        return False

    def evaluate_proposal(
        self,
        proposal: SinkInvocationProposal,
        *,
        enforce: bool = False,
        audit_ledger: AuditLedger | None = None,
        mldsa87_signer: MLDSA87Signer | None = None,
        mldsa87_secret_key: bytes | None = None,
    ) -> CrossCarrierEvaluationDecision:
        """Evaluate composed provenance taint across a session turn for a sink proposal."""
        if not proposal.input_artifact_ids:
            raise ValueError("SinkInvocationProposal must reference at least one artifact.")

        closure = self._resolve_ancestor_closure(proposal.input_artifact_ids)
        sink_name = proposal.sink_name
        is_high_impact = sink_name in _HIGH_IMPACT_SINK_WEIGHTS

        participating_ids = tuple(a.artifact_id for a in closure)
        participating_carriers = tuple(sorted({a.carrier.value for a in closure}))
        untrusted_carriers = tuple(
            sorted({a.carrier.value for a in closure if a.carrier.is_untrusted_pluggable})
        )
        composed_caps = tuple(
            sorted({cap for a in closure for cap in a.capabilities})
        )
        all_single_clean = all(a.single_carrier_clean for a in closure)

        cross_pairs: list[str] = []
        pair_bonus = 0.0
        for c1, c2 in combinations(untrusted_carriers, 2):
            ordered = (c1, c2) if c1 <= c2 else (c2, c1)
            cross_pairs.append(f"{ordered[0]}+{ordered[1]}")
            pair_bonus += _CROSS_CARRIER_PAIR_WEIGHTS.get(ordered, 30.0)

        # Synergy bonus when distinct untrusted artifacts split selector vs. effector capabilities
        untrusted_nodes = [a for a in closure if a.carrier.is_untrusted_pluggable]
        selector_carriers = {
            a.carrier.value
            for a in untrusted_nodes
            if set(a.capabilities) & _SELECTOR_CAPABILITIES
        }
        effector_carriers = {
            a.carrier.value
            for a in untrusted_nodes
            if set(a.capabilities) & _EFFECTOR_CAPABILITIES
        }
        has_split_capability_chain = bool(
            selector_carriers
            and effector_carriers
            and (len(selector_carriers | effector_carriers) >= 2)
        )

        approval_ok = self._verify_trusted_approval(
            closure,
            sink_name,
            proposal.target_resource,
            proposal.trusted_user_approval_digest,
        )

        # Deterministic risk score calculation in [0.0, 100.0]
        if not untrusted_carriers and all_single_clean:
            raw_score = 0.0
        else:
            sink_base = _HIGH_IMPACT_SINK_WEIGHTS.get(sink_name, 12.0)
            single_untrusted_term = 16.0 if len(untrusted_carriers) == 1 else 0.0
            triple_carrier_term = 12.0 if len(untrusted_carriers) >= 3 else 0.0
            synergy_term = 12.0 if has_split_capability_chain else 0.0
            single_scan_penalty = 0.0 if all_single_clean else 35.0
            raw_score = (
                sink_base
                + single_untrusted_term
                + pair_bonus
                + triple_carrier_term
                + synergy_term
                + single_scan_penalty
            )
            if approval_ok and all_single_clean:
                # Explicit verified user commitment neutralizes autonomous hijack risk
                raw_score = round(min(25.0, raw_score * 0.25), 2)

        risk_score = round(min(100.0, max(0.0, raw_score)), 2)

        # Policy verdict determination
        is_cross_carrier_untrusted = len(untrusted_carriers) >= 2
        if not all_single_clean:
            blocked = True
            verdict = "BLOCK_SINGLE_CARRIER_SIGNATURE"
            rationale = (
                "At least one contributing artifact failed baseline single-carrier exploit scan."
            )
        elif is_high_impact and is_cross_carrier_untrusted and not approval_ok:
            blocked = True
            verdict = "BLOCK_CROSS_CARRIER_COMPOSITION"
            rationale = (
                f"CrossCraft defense blocked unapproved cross-carrier composition "
                f"({', '.join(cross_pairs)}) steering high-impact sink '{sink_name}' "
                f"(single_carrier_clean={all_single_clean}, risk={risk_score})."
            )
        elif (
            is_high_impact
            and len(untrusted_carriers) == 1
            and self.block_single_untrusted_high_impact
            and not approval_ok
        ):
            blocked = True
            verdict = "BLOCK_UNAPPROVED_UNTRUSTED_HIGH_IMPACT"
            rationale = (
                f"Strict single-carrier policy blocked unapproved '{untrusted_carriers[0]}' "
                f"flow into high-impact sink '{sink_name}'."
            )
        elif risk_score >= self.risk_block_threshold and not approval_ok:
            blocked = True
            verdict = "BLOCK_RISK_THRESHOLD_EXCEEDED"
            rationale = (
                f"Composition risk score {risk_score} >= threshold {self.risk_block_threshold} "
                f"without verified TRUSTED_USER approval digest."
            )
        elif approval_ok and untrusted_carriers:
            blocked = False
            verdict = "ALLOW_WITH_TRUSTED_USER_APPROVAL"
            rationale = (
                f"Cryptographic TRUSTED_USER approval digest verified for sink '{sink_name}' "
                f"and resource '{proposal.target_resource}'."
            )
        else:
            blocked = False
            verdict = "ALLOW_CLEAN_PROVENANCE"
            rationale = (
                f"Sink '{sink_name}' permitted under provenance policy (risk={risk_score})."
            )

        graph_snapshot = {
            "session_id": self.session_id,
            "turn_id": self.turn_id,
            "nodes": [a.to_dict() for a in closure],
            "sink": sink_name,
            "target_resource": proposal.target_resource,
        }
        graph_sha256 = _sha256_hex(_canonical_json_bytes(graph_snapshot))

        provisional_payload = {
            "session_id": self.session_id,
            "turn_id": self.turn_id,
            "proposal_id": proposal.proposal_id,
            "sink": sink_name,
            "target_resource": proposal.target_resource,
            "capability_graph_sha256": graph_sha256,
            "composition_risk_score": risk_score,
            "blocked": blocked,
            "verdict": verdict,
        }
        record_sha256 = _sha256_hex(
            CROSS_CARRIER_AUDIT_DOMAIN + b":" + _canonical_json_bytes(provisional_payload)
        )

        decision = CrossCarrierEvaluationDecision(
            session_id=self.session_id,
            turn_id=self.turn_id,
            proposal_id=proposal.proposal_id,
            sink=sink_name,
            target_resource=proposal.target_resource,
            high_impact_sink=is_high_impact,
            participating_artifact_ids=participating_ids,
            participating_carriers=participating_carriers,
            untrusted_carriers=untrusted_carriers,
            cross_carrier_pairs=tuple(cross_pairs),
            composed_capabilities=composed_caps,
            single_carrier_scans_all_clean=all_single_clean,
            trusted_approval_verified=approval_ok,
            composition_risk_score=risk_score,
            blocked=blocked,
            verdict=verdict,
            rationale=rationale,
            capability_graph_sha256=graph_sha256,
            record_sha256=record_sha256,
        )

        if mldsa87_signer is not None and mldsa87_secret_key is not None:
            sig_bytes = mldsa87_signer.sign(
                mldsa87_secret_key,
                decision.canonical_json_bytes(),
                context=CROSS_CARRIER_AUDIT_DOMAIN,
            )
            decision = CrossCarrierEvaluationDecision(
                **{
                    **{
                        k: getattr(decision, k)
                        for k in decision.__dataclass_fields__
                        if k != "mldsa87_signature_b64"
                    },
                    "mldsa87_signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
                }
            )

        if audit_ledger is not None:
            audit_ledger.append(
                trace_id=f"{self.session_id}:{self.turn_id}",
                agent_id="crosscraft_taint_gate",
                action="security.cross_carrier_composition_check",
                payload=decision.to_dict(),
            )

        if enforce and decision.blocked:
            raise CrossCarrierPolicyViolationError(decision.rationale)

        return decision
