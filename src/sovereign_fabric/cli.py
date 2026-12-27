"""CLI Demo, Tamper-Detection Proof & Throughput Benchmark Runner.

Usage:
    PYTHONPATH=src python3 -m sovereign_fabric.cli --demo
    PYTHONPATH=src python3 -m sovereign_fabric.cli --demo --benchmark 25
    PYTHONPATH=src python3 -m sovereign_fabric.cli --serve --port 8080
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import json
import statistics
import time
from typing import Any

from . import __version__
from .agents import SovereignTriageRuntime
from .audit_ledger import AuditLedger, LedgerTamperError
from .cbom import build_cyclonedx_cbom, scan_path_for_cbom
from .pqc_envelope import EnvelopeAuthenticationError, HybridPQCEnvelope, MLKEM1024Engine
from .server import AsyncHTTPFabricServer

SAMPLE_INCIDENT: dict[str, Any] = {
    "incident_id": "INC-2026-PQC-0941",
    "incident_summary": (
        "Regulated solvency filing gateway experienced p99 latency spike (248ms) "
        "on classical ECDHE-only TLS links carrying 10-year retention records for "
        "auditor jane.doe@solvency-audit.example.org (ref SSN 123-45-6789, token sk-live99887766aabb). "
        "Assess HNDL post-quantum exposure, enforce PII redaction, and emit remediation plan."
    ),
    "telemetry": {
        "p99_latency_ms": 248.4,
        "error_rate_pct": 2.15,
        "retention_years": 10,
        "contains_regulated_data": True,
        "legacy_classical_kex": True,
    },
}


def _flip_single_bit_in_b64(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    mid = len(raw) // 2
    raw[mid] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


async def run_demo(*, benchmark_runs: int = 20, as_json: bool = False, cnsa2_strict: bool = False) -> dict[str, Any]:
    """Execute end-to-end multi-agent workflow, PQC seal, tamper attack test, and benchmark."""
    t_keygen_0 = time.perf_counter()
    envelope = HybridPQCEnvelope(MLKEM1024Engine()) if cnsa2_strict else HybridPQCEnvelope()
    runtime = SovereignTriageRuntime(envelope=envelope)
    keygen_ms = (time.perf_counter() - t_keygen_0) * 1000.0
    assert runtime.keypair is not None

    # 1. Execute primary multi-agent workflow + ML-KEM-768 audit sealing
    bundle_res = await runtime.run_triage(SAMPLE_INCIDENT, require_deep_audit=True)
    exec_res = bundle_res.execution
    plan = exec_res.final_state["remediation_plan"]

    # 2. Active adversarial simulation A: 1-bit flip inside PQC ciphertext (HNDL / transit tamper)
    forged_pqc_dict = bundle_res.sealed_bundle.to_dict()
    forged_pqc_dict["pqc_envelope"]["ciphertext_b64"] = _flip_single_bit_in_b64(
        forged_pqc_dict["pqc_envelope"]["ciphertext_b64"]
    )
    from .audit_ledger import SealedAuditBundle

    forged_bundle = SealedAuditBundle.from_dict(forged_pqc_dict)
    pqc_tamper_rejected = False
    pqc_rejection_reason = ""
    try:
        AuditLedger.open_and_verify_pqc_bundle(
            forged_bundle, runtime.envelope, runtime.keypair
        )
    except (EnvelopeAuthenticationError, LedgerTamperError) as exc:
        pqc_tamper_rejected = True
        pqc_rejection_reason = str(exc)

    # 3. Active adversarial simulation B: 1-bit payload mutation inside audit chain
    cloned_ledger = AuditLedger.from_dict(bundle_res.ledger.to_dict())
    mid_idx = len(cloned_ledger.entries) // 2
    cloned_ledger.entries[mid_idx].payload["latency_ms"] = -999.0
    chain_report = cloned_ledger.verify_integrity(strict=False)

    # 4. Multi-iteration latency & throughput benchmark
    latencies_ms: list[float] = []
    bench_t0 = time.perf_counter()
    for i in range(benchmark_runs):
        t0 = time.perf_counter()
        await runtime.run_triage(
            SAMPLE_INCIDENT,
            trace_id=f"bench-{i:04d}",
            require_deep_audit=True,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    bench_wall_s = time.perf_counter() - bench_t0
    throughput_wps = benchmark_runs / max(bench_wall_s, 1e-9)

    latencies_sorted = sorted(latencies_ms)
    p50_ms = statistics.median(latencies_sorted)
    p95_idx = min(len(latencies_sorted) - 1, int(round(0.95 * (len(latencies_sorted) - 1))))
    p95_ms = latencies_sorted[p95_idx]

    summary: dict[str, Any] = {
        "runtime": {
            "version": __version__,
            "pqc_suite": bundle_res.sealed_bundle.pqc_envelope.suite_id,
            "kem_algorithm": runtime.envelope.kem.algorithm,
            "kem_provider": runtime.envelope.kem.provider_name,
            "key_id": runtime.keypair.key_id,
            "keygen_latency_ms": round(keygen_ms, 3),
        },
        "workflow": {
            "trace_id": exec_res.trace_id,
            "visited_order": exec_res.visited_order,
            "cycles_executed": exec_res.cycles_executed,
            "replay_fingerprint": exec_res.replay_fingerprint,
            "workflow_latency_ms": round(exec_res.total_latency_ms, 3),
            "critic_verdict": exec_res.final_state["critic_verdict"],
            "critic_quality_score": exec_res.final_state["critic_quality_score"],
            "remediation_plan": plan,
        },
        "audit_and_pqc_security": {
            "ledger_entries": bundle_res.verification.entry_count,
            "head_sha256": bundle_res.verification.head_hash,
            "merkle_root_sha256": bundle_res.verification.merkle_root,
            "pqc_bundle_verified": bundle_res.verification.valid,
            "ciphertext_1bit_flip_rejected": pqc_tamper_rejected,
            "ciphertext_rejection_reason": pqc_rejection_reason,
            "ledger_1bit_mutation_detected": not chain_report.valid,
            "ledger_corrupted_index": chain_report.corrupted_index,
            "ledger_failure_reason": chain_report.failure_reason,
        },
        "benchmark": {
            "iterations": benchmark_runs,
            "p50_latency_ms": round(p50_ms, 3),
            "p95_latency_ms": round(p95_ms, 3),
            "throughput_workflows_per_sec": round(throughput_wps, 2),
        },
    }

    if as_json:
        print(json.dumps(summary, indent=2))
        return summary

    _print_executive_report(summary)
    return summary


def _print_executive_report(report: dict[str, Any]) -> None:
    rt = report["runtime"]
    wf = report["workflow"]
    sec = report["audit_and_pqc_security"]
    bm = report["benchmark"]
    plan = wf["remediation_plan"]

    bar = "=" * 78
    print(bar)
    print(f" SOVEREIGN PQC AGENT FABRIC v{rt['version']} — MULTI-AGENT & FIPS 203 EXECUTION REPORT")
    print(bar)
    print(f" PQC Crypto Suite   : {rt['pqc_suite']}")
    print(f" KEM Engine         : {rt['kem_algorithm']} ({rt['kem_provider']}) | KeyID: {rt['key_id']}")
    print(f" KeyGen Latency     : {rt['keygen_latency_ms']:.3f} ms")
    print("-" * 78)
    print(f" Trace ID           : {wf['trace_id']}")
    print(f" Agent Execution    : {' -> '.join(wf['visited_order'])}")
    print(f" Bounded Cycles     : {wf['cycles_executed']} | Critic: {wf['critic_verdict']} (score={wf['critic_quality_score']})")
    print(f" Replay Fingerprint : {wf['replay_fingerprint'][:48]}...")
    print(f" Sanitized Incident : {plan['sanitized_incident']}")
    print(f" PII Redactions     : {plan['pii_redactions_applied']} | Severity: {plan['severity']} (Risk={plan['risk_index']}, HNDL={plan['hndl_exposure']})")
    print(f" Policy Citations   : {', '.join(plan['citations'])}")
    print(f" Enforced Controls  : {', '.join(plan['enforced_controls'])}")
    print("-" * 78)
    print(f" Audit Chain Entries: {sec['ledger_entries']} | Verified: {sec['pqc_bundle_verified']}")
    print(f" Chain Head SHA-256 : {sec['head_sha256']}")
    print(f" RFC6962 Merkle Root: {sec['merkle_root_sha256']}")
    print(f" PQC 1-Bit Tamper   : {'REJECTED (PASS)' if sec['ciphertext_1bit_flip_rejected'] else 'FAILED'}")
    print(f"                      -> {sec['ciphertext_rejection_reason']}")
    print(f" Chain 1-Bit Tamper : {'DETECTED (PASS)' if sec['ledger_1bit_mutation_detected'] else 'FAILED'} at entry #{sec['ledger_corrupted_index']}")
    print(f"                      -> {sec['ledger_failure_reason']}")
    print("-" * 78)
    print(
        f" Benchmark ({bm['iterations']} runs) : p50 = {bm['p50_latency_ms']:.3f} ms | "
        f"p95 = {bm['p95_latency_ms']:.3f} ms | "
        f"Throughput = {bm['throughput_workflows_per_sec']:.2f} full PQC workflows/sec"
    )
    print(bar)


async def _serve_forever(host: str, port: int) -> None:
    server = AsyncHTTPFabricServer(host=host, port=port)
    await server.start()
    print(
        f"Sovereign PQC Agent Fabric listening on http://{host}:{server.bound_port} "
        f"(/health, /mcp, /v1/triage, /v1/audit/verify)"
    )
    stop_event = asyncio.Event()
    await stop_event.wait()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sovereign-fabric",
        description="Sovereign Multi-Agent Orchestration & Post-Quantum Crypto-Agile Runtime",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run end-to-end multi-agent compliance triage, PQC envelope seal, and tamper proofs",
    )
    parser.add_argument(
        "--benchmark",
        type=int,
        default=20,
        metavar="N",
        help="Number of full PQC workflow iterations for latency/throughput benchmark (default: 20)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output for --demo",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start the zero-dependency async HTTP & MCP JSON-RPC 2.0 server",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    parser.add_argument(
        "--cnsa2-strict",
        action="store_true",
        help="Enforce NSA CNSA 2.0 Category-5 NSS suite (ML-KEM-1024, k=4) instead of default ML-KEM-768",
    )
    parser.add_argument(
        "--cbom",
        metavar="PATH",
        help="Scan a file or repository and emit a CycloneDX 1.6 CBOM + 12-jurisdiction PQC matrix",
    )
    parser.add_argument(
        "--cbom-jurisdiction",
        default="ALL",
        help="Jurisdiction filter for --cbom (e.g. ALL, US-CNSA2, FR-ANSSI, IN-CII, SG-MAS, EU-NIS2, JP-GOV)",
    )
    parser.add_argument(
        "--cbom-as-of",
        default=None,
        help="Reference date YYYY-MM-DD for --cbom regulatory countdown calculation",
    )

    args = parser.parse_args(argv)
    if args.cbom:
        import pathlib

        findings = scan_path_for_cbom(args.cbom)
        cbom_doc = build_cyclonedx_cbom(
            pathlib.Path(args.cbom).resolve().name,
            findings,
            as_of=args.cbom_as_of,
            jurisdiction_filter=args.cbom_jurisdiction,
        )
        print(json.dumps(cbom_doc, indent=2))
        return 0
    if args.serve:
        try:
            asyncio.run(_serve_forever(args.host, args.port))
        except KeyboardInterrupt:
            pass
        return 0

    # Default to demo when --demo is passed or no sub-flag is given
    asyncio.run(run_demo(benchmark_runs=max(1, args.benchmark), as_json=args.json, cnsa2_strict=args.cnsa2_strict))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
