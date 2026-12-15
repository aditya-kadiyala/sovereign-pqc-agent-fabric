"""Enterprise Multi-Agent Workflow: Planner -> [Retriever || ToolExecutor] -> Verifier -> Critic.

Combines:
- Embedded Hybrid Search (BM25 + feature-hashed cosine vector scoring) exposed via MCP.
- Deterministic policy & anomaly evaluation ("AI Assists, Never Calculates" invariant).
- Parallel fan-out, bounded cyclic refinement, hash-chained audit logging, and
  NIST FIPS 203 (ML-KEM-768) post-quantum audit sealing.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from typing import Any

from .audit_ledger import AuditLedger, LedgerVerificationReport, SealedAuditBundle
from .graph import (
    END,
    CircuitBreaker,
    ExecutionResult,
    RetryPolicy,
    StateGraph,
    TraceEvent,
)
from .mcp_registry import MCPToolRegistry
from .pqc_envelope import HybridPQCEnvelope, KEMKeyPair

# Curated sovereign policy & runbook corpus for hybrid BM25 + Cosine retrieval
ENTERPRISE_POLICY_CORPUS: tuple[dict[str, Any], ...] = (
    {
        "doc_id": "POL-PQC-203",
        "title": "NIST FIPS 203 ML-KEM-768 Crypto-Agility Mandate",
        "domain": "pqc_security",
        "text": (
            "All long-retention regulatory telemetry and multi-agent audit trails with "
            "retention >= 5 years MUST encapsulate session keys using NIST FIPS 203 "
            "ML-KEM-768 hybridized with HKDF-SHA256 to neutralize Harvest-Now-Decrypt-Later "
            "(HNDL) interception on TLS 1.3 and inter-cluster gRPC links."
        ),
    },
    {
        "doc_id": "POL-PQC-204",
        "title": "NIST FIPS 204 ML-DSA & Tamper-Evident Ledger Standard",
        "domain": "pqc_security",
        "text": (
            "Agentic control planes must commit every state transition and MCP tool "
            "dispatch to an append-only SHA-256 hash chain with RFC 6962 domain-separated "
            "Merkle roots before sealing in an Encrypt-then-MAC post-quantum envelope."
        ),
    },
    {
        "doc_id": "POL-REG-NAIC-01",
        "title": "Financial Regulatory Lineage & Deterministic Calculation Guardrail",
        "domain": "regulatory_solvency",
        "text": (
            "Under the 'AI Assists, Never Calculates' governance principle, generative "
            "agents extract context and cite canonical policy sections, while solvency "
            "ratios, reserve thresholds, and SLA breach severities are computed exclusively "
            "by deterministic schema-validated MCP tools with 10-year audit retention."
        ),
    },
    {
        "doc_id": "RUN-EDGE-GRPC-07",
        "title": "High-Throughput Edge gRPC & Circuit-Breaker Remediation Runbook",
        "domain": "edge_reliability",
        "text": (
            "When p99 microservice latency exceeds 180ms or error rate exceeds 1.5%, "
            "isolate downstream saturation via tri-state circuit breakers, enforce "
            "bounded exponential retry budgets, and verify offline edge license quorum."
        ),
    },
    {
        "doc_id": "POL-PRIV-PII-04",
        "title": "Zero-Trust PII Redaction Before Persistence & Egress",
        "domain": "privacy_governance",
        "text": (
            "All SSNs, bearer tokens, email addresses, and subscriber identifiers must be "
            "redacted deterministically by the Verifier stage prior to response emission "
            "or external observability export."
        ),
    },
)

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BEARER_RE = re.compile(r"\b(?:sk|tok|key)-[A-Za-z0-9]{8,}\b")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _hashed_embedding(tokens: list[str], dim: int = 64) -> list[float]:
    vec = [0.0] * dim
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        bucket = digest[0] % dim
        sign = 1.0 if (digest[1] & 1) == 0 else -1.0
        vec[bucket] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [v / norm for v in vec]
    return vec


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _hybrid_search_corpus(
    query: str, top_k: int = 3, domain_boost: str | None = None
) -> list[dict[str, Any]]:
    """Zero-dependency BM25 + 64-dim hashed cosine vector hybrid ranker."""
    q_tokens = _tokenize(query)
    if not q_tokens:
        return []
    q_vec = _hashed_embedding(q_tokens)

    doc_tokens_list = [_tokenize(d["title"] + " " + d["text"]) for d in ENTERPRISE_POLICY_CORPUS]
    avg_dl = sum(len(dtoks) for dtoks in doc_tokens_list) / len(doc_tokens_list)
    n_docs = len(ENTERPRISE_POLICY_CORPUS)

    # Precompute document frequencies
    df: dict[str, int] = {}
    for q_tok in set(q_tokens):
        df[q_tok] = sum(1 for dtoks in doc_tokens_list if q_tok in dtoks)

    scored: list[dict[str, Any]] = []
    k1, b = 1.5, 0.75
    for doc, dtoks in zip(ENTERPRISE_POLICY_CORPUS, doc_tokens_list):
        bm25 = 0.0
        dl = max(len(dtoks), 1)
        for q_tok in q_tokens:
            tf = dtoks.count(q_tok)
            if tf == 0:
                continue
            idf = math.log(1.0 + (n_docs - df[q_tok] + 0.5) / (df[q_tok] + 0.5))
            denom = tf + k1 * (1.0 - b + b * (dl / avg_dl))
            bm25 += idf * ((tf * (k1 + 1.0)) / denom)

        d_vec = _hashed_embedding(dtoks)
        cos_sim = max(0.0, _cosine(q_vec, d_vec))
        hybrid_score = 0.65 * bm25 + 0.35 * cos_sim
        if domain_boost and doc["domain"] == domain_boost:
            hybrid_score += 0.25

        scored.append(
            {
                "doc_id": doc["doc_id"],
                "title": doc["title"],
                "domain": doc["domain"],
                "score": round(hybrid_score, 4),
                "snippet": doc["text"],
            }
        )

    scored.sort(key=lambda item: (-item["score"], item["doc_id"]))
    return scored[:top_k]


def build_enterprise_mcp_registry() -> MCPToolRegistry:
    """Create an MCP JSON-RPC 2.0 registry populated with sovereign enterprise tools."""
    registry = MCPToolRegistry(
        server_name="sovereign-pqc-agent-fabric",
        server_version="1.0.0",
    )

    def _tool_hybrid_search(args: dict[str, Any]) -> dict[str, Any]:
        hits = _hybrid_search_corpus(
            query=args["query"],
            top_k=args.get("top_k", 3),
            domain_boost=args.get("domain_boost"),
        )
        return {"query": args["query"], "hits": hits, "hit_count": len(hits)}

    def _tool_inspect_anomaly(args: dict[str, Any]) -> dict[str, Any]:
        p99_ms = float(args["p99_latency_ms"])
        err_pct = float(args["error_rate_pct"])
        retention_yrs = int(args["retention_years"])
        legacy_tls_only = bool(args.get("legacy_classical_kex", True))

        sla_breach = p99_ms > 180.0 or err_pct > 1.5
        hndl_exposure = retention_yrs >= 5 and legacy_tls_only
        risk_index = min(
            100.0,
            round(
                (p99_ms / 4.0)
                + (err_pct * 12.0)
                + (35.0 if hndl_exposure else 5.0),
                2,
            ),
        )
        if risk_index >= 75.0:
            severity = "CRITICAL"
        elif risk_index >= 45.0:
            severity = "HIGH"
        else:
            severity = "MODERATE"

        return {
            "sla_breach": sla_breach,
            "hndl_exposure": hndl_exposure,
            "risk_index": risk_index,
            "severity": severity,
        }

    def _tool_evaluate_controls(args: dict[str, Any]) -> dict[str, Any]:
        retention_years = int(args["retention_years"])
        contains_regulated_data = bool(args["contains_regulated_data"])
        required_controls: list[str] = ["SHA256-MERKLE-AUDIT-CHAIN"]
        if retention_years >= 5 or contains_regulated_data:
            required_controls.append("NIST-FIPS-203-ML-KEM-768-HYBRID")
        if contains_regulated_data:
            required_controls.append("ZERO-TRUST-PII-REDACTION")
            required_controls.append("DETERMINISTIC-CALC-GUARDRAIL")

        return {
            "compliant_with_classical_only": not (
                retention_years >= 5 or contains_regulated_data
            ),
            "required_pqc_suite": "PQC-HYBRID-ML-KEM-768-HKDF-SHA256-ETM-V1",
            "required_controls": required_controls,
            "mandatory_retention_years": max(retention_years, 10 if contains_regulated_data else retention_years),
        }

    def _tool_redact_pii(args: dict[str, Any]) -> dict[str, Any]:
        raw_text = args["text"]
        redactions = 0

        def _count_sub(pattern: re.Pattern[str], repl: str, text: str) -> str:
            nonlocal redactions
            new_text, n = pattern.subn(repl, text)
            redactions += n
            return new_text

        cleaned = _count_sub(_SSN_RE, "[REDACTED-SSN]", raw_text)
        cleaned = _count_sub(_BEARER_RE, "[REDACTED-SECRET]", cleaned)
        cleaned = _count_sub(_EMAIL_RE, "[REDACTED-EMAIL]", cleaned)
        return {"sanitized_text": cleaned, "redaction_count": redactions}

    registry.register(
        name="corpus.hybrid_search",
        description="Execute BM25 + Cosine vector hybrid retrieval across sovereign compliance & PQC policies.",
        input_schema={
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 2},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 5},
                "domain_boost": {"type": "string"},
            },
            "additionalProperties": False,
        },
        handler=_tool_hybrid_search,
        tags=("rag", "hybrid-search", "policy"),
        read_only=True,
    )

    registry.register(
        name="telemetry.inspect_anomaly",
        description="Deterministically score latency, error-rate SLA breach, and HNDL post-quantum exposure.",
        input_schema={
            "type": "object",
            "required": ["p99_latency_ms", "error_rate_pct", "retention_years"],
            "properties": {
                "p99_latency_ms": {"type": "number", "minimum": 0},
                "error_rate_pct": {"type": "number", "minimum": 0, "maximum": 100},
                "retention_years": {"type": "integer", "minimum": 0, "maximum": 100},
                "legacy_classical_kex": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        handler=_tool_inspect_anomaly,
        tags=("telemetry", "sla", "hndl"),
        read_only=True,
    )

    registry.register(
        name="compliance.evaluate_controls",
        description="Evaluate required NIST FIPS 203 PQC and regulatory audit controls for a workload.",
        input_schema={
            "type": "object",
            "required": ["retention_years", "contains_regulated_data"],
            "properties": {
                "retention_years": {"type": "integer", "minimum": 0, "maximum": 100},
                "contains_regulated_data": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        handler=_tool_evaluate_controls,
        tags=("compliance", "fips-203", "governance"),
        read_only=True,
    )

    registry.register(
        name="security.redact_pii",
        description="Deterministically scrub SSNs, secrets, and email PII prior to egress.",
        input_schema={
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": {"type": "string"},
            },
            "additionalProperties": False,
        },
        handler=_tool_redact_pii,
        tags=("security", "pii", "guardrail"),
        read_only=True,
    )

    return registry


def build_triage_state_graph(
    registry: MCPToolRegistry,
    *,
    require_deep_audit: bool = True,
) -> StateGraph[dict[str, Any]]:
    """Construct the Planner -> [Retriever || ToolExecutor] -> Verifier -> Critic StateGraph."""
    graph: StateGraph[dict[str, Any]] = StateGraph(
        name="sovereign-enterprise-triage-graph",
        max_steps=20,
    )

    retry_default = RetryPolicy(max_attempts=2, initial_backoff_seconds=0.002)
    breaker_tools = CircuitBreaker(failure_threshold=4, recovery_timeout_seconds=1.5)

    async def planner_agent(state: dict[str, Any]) -> dict[str, Any]:
        summary = str(state.get("incident_summary", ""))
        lower = summary.lower()
        if "quantum" in lower or "kem" in lower or "hndl" in lower or "tls" in lower:
            domain = "pqc_security"
        elif "solvency" in lower or "filing" in lower or "regulatory" in lower:
            domain = "regulatory_solvency"
        else:
            domain = "edge_reliability"

        search_query = (
            f"{summary} NIST FIPS 203 ML-KEM-768 HNDL Merkle audit deterministic guardrail"
        )
        return {
            "classified_domain": domain,
            "search_query": search_query,
            "revision_round": int(state.get("revision_round", 0)),
            "agent_trail": ["planner"],
        }

    async def retriever_agent(state: dict[str, Any]) -> dict[str, Any]:
        resp = await registry.call_tool(
            "corpus.hybrid_search",
            {
                "query": state["search_query"],
                "top_k": 3,
                "domain_boost": state["classified_domain"],
            },
        )
        hits = resp["result"]["hits"]
        return {
            "retrieved_docs": hits,
            "citations": [h["doc_id"] for h in hits],
            "agent_trail": ["retriever"],
        }

    async def tool_executor_agent(state: dict[str, Any]) -> dict[str, Any]:
        metrics = state.get("telemetry", {})
        p99 = float(metrics.get("p99_latency_ms", 242.0))
        err = float(metrics.get("error_rate_pct", 2.1))
        ret_years = int(metrics.get("retention_years", 10))
        regulated = bool(metrics.get("contains_regulated_data", True))
        legacy_kex = bool(metrics.get("legacy_classical_kex", True))

        anomaly_call = await registry.call_tool(
            "telemetry.inspect_anomaly",
            {
                "p99_latency_ms": p99,
                "error_rate_pct": err,
                "retention_years": ret_years,
                "legacy_classical_kex": legacy_kex,
            },
        )
        controls_call = await registry.call_tool(
            "compliance.evaluate_controls",
            {
                "retention_years": ret_years,
                "contains_regulated_data": regulated,
            },
        )
        return {
            "anomaly_assessment": anomaly_call["result"],
            "control_mandates": controls_call["result"],
            "agent_trail": ["tool_executor"],
        }

    async def verifier_agent(state: dict[str, Any]) -> dict[str, Any]:
        raw_summary = str(state.get("incident_summary", ""))
        pii_call = await registry.call_tool("security.redact_pii", {"text": raw_summary})
        sanitized = pii_call["result"]["sanitized_text"]
        redactions = pii_call["result"]["redaction_count"]

        citations = list(state.get("citations", []))
        anomaly = state.get("anomaly_assessment", {})
        controls = state.get("control_mandates", {})

        # Verify deterministic guardrail completeness
        has_pqc_citation = "POL-PQC-203" in citations or "POL-PQC-204" in citations
        has_privacy_citation = "POL-PRIV-PII-04" in citations or redactions == 0
        evidence_coverage = round(
            min(
                1.0,
                0.35 * len(citations)
                + (0.15 if has_pqc_citation else 0.0)
                + (0.15 if has_privacy_citation else 0.0),
            ),
            3,
        )

        remediation_plan = {
            "sanitized_incident": sanitized,
            "pii_redactions_applied": redactions,
            "severity": anomaly.get("severity", "UNKNOWN"),
            "risk_index": anomaly.get("risk_index", 0.0),
            "hndl_exposure": anomaly.get("hndl_exposure", False),
            "enforced_pqc_suite": controls.get("required_pqc_suite"),
            "enforced_controls": controls.get("required_controls", []),
            "mandatory_retention_years": controls.get("mandatory_retention_years", 10),
            "citations": citations,
        }
        return {
            "sanitized_summary": sanitized,
            "pii_redactions": redactions,
            "evidence_coverage": evidence_coverage,
            "remediation_plan": remediation_plan,
            "agent_trail": ["verifier"],
        }

    async def supplemental_refiner_agent(state: dict[str, Any]) -> dict[str, Any]:
        """Bounded cyclic refinement pass pulling privacy & edge runbook citations."""
        extra_resp = await registry.call_tool(
            "corpus.hybrid_search",
            {
                "query": "Zero-Trust PII Redaction SSN email circuit breaker edge gRPC runbook",
                "top_k": 3,
                "domain_boost": "privacy_governance",
            },
        )
        merged_docs = {d["doc_id"]: d for d in state.get("retrieved_docs", [])}
        for hit in extra_resp["result"]["hits"]:
            merged_docs[hit["doc_id"]] = hit
        ordered_docs = list(merged_docs.values())
        return {
            "retrieved_docs": ordered_docs,
            "citations": sorted(merged_docs.keys()),
            "revision_round": int(state.get("revision_round", 0)) + 1,
            "agent_trail": ["supplemental_refiner"],
        }

    async def critic_agent(state: dict[str, Any]) -> dict[str, Any]:
        citations = list(state.get("citations", []))
        redactions = int(state.get("pii_redactions", 0))
        rev_round = int(state.get("revision_round", 0))

        needs_privacy_doc = redactions > 0 and "POL-PRIV-PII-04" not in citations
        needs_refinement = (
            require_deep_audit
            and rev_round < 1
            and (needs_privacy_doc or len(citations) < 4)
        )

        verdict = "REFINE_EVIDENCE" if needs_refinement else "APPROVED_FOR_PQC_SEAL"
        quality_score = round(
            min(1.0, 0.55 + 0.10 * len(citations) + (0.05 if not needs_privacy_doc else 0.0)),
            3,
        )
        return {
            "critic_verdict": verdict,
            "critic_quality_score": quality_score,
            "agent_trail": ["critic"],
        }

    def critic_router(state: dict[str, Any]) -> str:
        if state.get("critic_verdict") == "REFINE_EVIDENCE":
            return "refine"
        return "approved"

    graph.add_node("planner", planner_agent, retry_policy=retry_default)
    graph.add_node("retriever", retriever_agent, retry_policy=retry_default)
    graph.add_node(
        "tool_executor",
        tool_executor_agent,
        retry_policy=retry_default,
        circuit_breaker=breaker_tools,
    )
    graph.add_node("verifier", verifier_agent, retry_policy=retry_default)
    graph.add_node(
        "supplemental_refiner", supplemental_refiner_agent, retry_policy=retry_default
    )
    graph.add_node("critic", critic_agent, retry_policy=retry_default)

    graph.set_entry_point("planner")
    graph.add_parallel_fanout(
        "planner",
        branches=["retriever", "tool_executor"],
        join_node="verifier",
    )
    graph.add_edge("verifier", "critic")
    graph.add_conditional_edges(
        "critic",
        critic_router,
        {
            "refine": "supplemental_refiner",
            "approved": END,
        },
    )
    graph.add_edge("supplemental_refiner", "verifier")
    return graph


@dataclass(slots=True)
class TriageBundleResult:
    """Complete execution artifact combining StateGraph output + PQC-sealed Audit Ledger."""

    execution: ExecutionResult
    ledger: AuditLedger
    sealed_bundle: SealedAuditBundle
    verification: LedgerVerificationReport


@dataclass(slots=True)
class SovereignTriageRuntime:
    """End-to-end Sovereign Multi-Agent + Post-Quantum Audit Runtime."""

    registry: MCPToolRegistry = field(default_factory=build_enterprise_mcp_registry)
    envelope: HybridPQCEnvelope = field(default_factory=HybridPQCEnvelope)
    keypair: KEMKeyPair | None = None

    def __post_init__(self) -> None:
        if self.keypair is None:
            self.keypair = self.envelope.generate_keypair()

    async def run_triage(
        self,
        incident_payload: dict[str, Any],
        *,
        trace_id: str | None = None,
        require_deep_audit: bool = True,
    ) -> TriageBundleResult:
        """Execute multi-agent triage, build hash-chained audit ledger, and seal with ML-KEM-768."""
        assert self.keypair is not None
        graph = build_triage_state_graph(
            self.registry, require_deep_audit=require_deep_audit
        )
        ledger = AuditLedger(ledger_id=f"ledger-{self.keypair.key_id}")

        def _audit_hook(evt: TraceEvent, snapshot: dict[str, Any]) -> None:
            ledger.append(
                trace_id=evt.trace_id,
                agent_id=evt.node,
                action=f"stategraph.{evt.phase}.{evt.status.lower()}",
                payload={
                    "seq": evt.seq,
                    "attempt": evt.attempt,
                    "input_digest": evt.input_digest,
                    "output_digest": evt.output_digest,
                    "latency_ms": round(evt.latency_ms, 4),
                    "citations": snapshot.get("citations", []),
                    "critic_verdict": snapshot.get("critic_verdict"),
                },
            )

        exec_result = await graph.execute(
            incident_payload,
            trace_id=trace_id,
            on_event=_audit_hook,
        )

        # Commit final deterministic decision record to ledger before PQC sealing
        ledger.append(
            trace_id=exec_result.trace_id,
            agent_id="sovereign_runtime",
            action="workflow.finalized",
            payload={
                "replay_fingerprint": exec_result.replay_fingerprint,
                "visited_order": exec_result.visited_order,
                "remediation_plan": exec_result.final_state.get("remediation_plan"),
                "critic_quality_score": exec_result.final_state.get("critic_quality_score"),
            },
        )

        sealed_bundle = ledger.seal_to_pqc_bundle(self.envelope, self.keypair)
        _, verification = AuditLedger.open_and_verify_pqc_bundle(
            sealed_bundle, self.envelope, self.keypair
        )
        return TriageBundleResult(
            execution=exec_result,
            ledger=ledger,
            sealed_bundle=sealed_bundle,
            verification=verification,
        )
