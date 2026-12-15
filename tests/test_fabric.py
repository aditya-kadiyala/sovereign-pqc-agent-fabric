"""Comprehensive Unit & Integration Tests for Sovereign PQC Agent Fabric."""

from __future__ import annotations

import asyncio
import base64
import json
import socket
import time
import unittest
from typing import Any

from sovereign_fabric.agents import SovereignTriageRuntime, build_enterprise_mcp_registry
from sovereign_fabric.audit_ledger import AuditLedger, LedgerTamperError, SealedAuditBundle
from sovereign_fabric.cli import SAMPLE_INCIDENT, run_demo
from sovereign_fabric.graph import (
    END,
    CircuitBreaker,
    CircuitBreakerOpenError,
    CircuitState,
    MaxCyclesExceededError,
    RetryPolicy,
    StateGraph,
)
from sovereign_fabric.mcp_registry import (
    ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND,
    ERR_PARSE_ERROR,
    MCPToolRegistry,
)
from sovereign_fabric.pqc_envelope import (
    MLKEM_N,
    MLKEM_Q,
    EnvelopeAuthenticationError,
    HybridPQCEnvelope,
    MLKEM768Engine,
    hkdf_sha256,
    ntt_base_mul,
    ntt_forward,
    ntt_inverse,
)
from sovereign_fabric.server import AsyncHTTPFabricServer


def _schoolbook_negacyclic_mul(a: list[int], b: list[int]) -> list[int]:
    """Reference O(n^2) polynomial multiplication in Z_3329[X]/(X^256 + 1)."""
    out = [0] * MLKEM_N
    for i in range(MLKEM_N):
        for j in range(MLKEM_N):
            prod = a[i] * b[j]
            if i + j < MLKEM_N:
                out[i + j] = (out[i + j] + prod) % MLKEM_Q
            else:
                out[i + j - MLKEM_N] = (out[i + j - MLKEM_N] - prod) % MLKEM_Q
    return out


async def _http_wire_request(
    server: AsyncHTTPFabricServer,
    method: str,
    path: str,
    body_obj: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Send a real HTTP/1.1 request over an OS full-duplex socketpair to AsyncHTTPFabricServer."""
    client_sock, server_sock = socket.socketpair()
    client_reader, client_writer = await asyncio.open_connection(sock=client_sock)
    server_reader, server_writer = await asyncio.open_connection(sock=server_sock)
    server_task = asyncio.create_task(
        server._handle_client(server_reader, server_writer)
    )
    try:
        raw_body = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(raw_body)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii") + raw_body
        client_writer.write(req)
        await client_writer.drain()

        resp_bytes = await client_reader.read()
        await server_task
        head_raw, _, payload_raw = resp_bytes.partition(b"\r\n\r\n")
        status_code = int(head_raw.decode("iso-8859-1").split(" ")[1])
        return status_code, json.loads(payload_raw.decode("utf-8"))
    finally:
        client_writer.close()
        try:
            await client_writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass


class TestPQCCryptoAndAuditChain(unittest.TestCase):
    """Tests for NIST FIPS 203 ML-KEM-768, HybridPQCEnvelope, and AuditLedger."""

    def test_01_fips203_ntt_matches_schoolbook_negacyclic_ring(self) -> None:
        poly_a = [(17 * i * i + 5 * i + 3) % MLKEM_Q for i in range(MLKEM_N)]
        poly_b = [(31 * i + 2027) % MLKEM_Q for i in range(MLKEM_N)]

        self.assertEqual(ntt_inverse(ntt_forward(poly_a)), poly_a)

        ntt_product = ntt_inverse(ntt_base_mul(ntt_forward(poly_a), ntt_forward(poly_b)))
        ref_product = _schoolbook_negacyclic_mul(poly_a, poly_b)
        self.assertEqual(ntt_product, ref_product)

    def test_02_mlkem768_keygen_encaps_decaps_geometry_and_determinism(self) -> None:
        kem = MLKEM768Engine()
        seed = bytes(range(64))
        kp1 = kem.keygen(seed=seed)
        kp2 = kem.keygen(seed=seed)

        self.assertEqual(kp1.public_key, kp2.public_key)
        self.assertEqual(kp1.secret_key, kp2.secret_key)
        self.assertEqual(len(kp1.public_key), MLKEM768Engine.PK_BYTES)
        self.assertEqual(len(kp1.secret_key), MLKEM768Engine.SK_BYTES)

        for trial in range(5):
            coins = bytes([(trial * 37 + k) & 0xFF for k in range(32)])
            ct, ss_sender = kem.encapsulate(kp1.public_key, randomness=coins)
            self.assertEqual(len(ct), MLKEM768Engine.CT_BYTES)
            self.assertEqual(len(ss_sender), MLKEM768Engine.SS_BYTES)
            ss_receiver = kem.decapsulate(kp1.secret_key, ct)
            self.assertEqual(ss_sender, ss_receiver)

    def test_03_mlkem768_fujisaki_okamoto_implicit_rejection_on_tamper(self) -> None:
        kem = MLKEM768Engine()
        kp = kem.keygen()
        ct, ss_valid = kem.encapsulate(kp.public_key)

        mutated = bytearray(ct)
        mutated[100] ^= 0x01
        ss_rejected = kem.decapsulate(kp.secret_key, bytes(mutated))
        self.assertEqual(len(ss_rejected), 32)
        self.assertNotEqual(ss_valid, ss_rejected)

    def test_04_hkdf_sha256_domain_separation(self) -> None:
        k1 = hkdf_sha256(ikm=b"secret", salt=b"salt-a", info=b"ctx-1", length=64)
        k2 = hkdf_sha256(ikm=b"secret", salt=b"salt-a", info=b"ctx-2", length=64)
        k3 = hkdf_sha256(ikm=b"secret", salt=b"salt-a", info=b"ctx-1", length=64)
        self.assertEqual(len(k1), 64)
        self.assertEqual(k1, k3)
        self.assertNotEqual(k1, k2)

    def test_05_hybrid_pqc_envelope_seal_and_open_roundtrip(self) -> None:
        env = HybridPQCEnvelope()
        kp = env.generate_keypair()
        plaintext = b"Sovereign multi-agent confidential compliance decision"
        aad = b"tenant=naic|retention=10y"

        sealed = env.seal(
            plaintext,
            recipient_public_key=kp.public_key,
            key_id=kp.key_id,
            aad=aad,
        )
        recovered = env.open(
            sealed,
            recipient_secret_key=kp.secret_key,
            recipient_public_key=kp.public_key,
            expected_aad=aad,
        )
        self.assertEqual(recovered, plaintext)

    def test_06_hybrid_pqc_envelope_rejects_1bit_ciphertext_flip(self) -> None:
        env = HybridPQCEnvelope()
        kp = env.generate_keypair()
        sealed = env.seal(
            b"Immutable regulatory payload",
            recipient_public_key=kp.public_key,
            key_id=kp.key_id,
            aad=b"v1",
        )
        tampered_dict = sealed.to_dict()
        ct_bytes = bytearray(base64.b64decode(tampered_dict["ciphertext_b64"]))
        ct_bytes[0] ^= 0x01
        tampered_dict["ciphertext_b64"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")

        from sovereign_fabric.pqc_envelope import PQCSealedPayload

        with self.assertRaises(EnvelopeAuthenticationError):
            env.open(
                PQCSealedPayload.from_dict(tampered_dict),
                recipient_secret_key=kp.secret_key,
                recipient_public_key=kp.public_key,
                expected_aad=b"v1",
            )

    def test_07_hybrid_pqc_envelope_rejects_kem_capsule_or_aad_tamper(self) -> None:
        env = HybridPQCEnvelope()
        kp = env.generate_keypair()
        sealed = env.seal(
            b"HNDL protected state",
            recipient_public_key=kp.public_key,
            key_id=kp.key_id,
            aad=b"header-authentic",
        )

        # Wrong expected AAD must fail immediately
        with self.assertRaises(EnvelopeAuthenticationError):
            env.open(
                sealed,
                recipient_secret_key=kp.secret_key,
                recipient_public_key=kp.public_key,
                expected_aad=b"header-forged",
            )

        # 1-bit flip in ML-KEM-768 capsule triggers FO implicit rejection -> derived MAC key mismatch
        tampered_dict = sealed.to_dict()
        kem_ct = bytearray(base64.b64decode(tampered_dict["kem_ciphertext_b64"]))
        kem_ct[42] ^= 0x80
        tampered_dict["kem_ciphertext_b64"] = base64.b64encode(bytes(kem_ct)).decode("ascii")

        from sovereign_fabric.pqc_envelope import PQCSealedPayload

        with self.assertRaises(EnvelopeAuthenticationError):
            env.open(
                PQCSealedPayload.from_dict(tampered_dict),
                recipient_secret_key=kp.secret_key,
                recipient_public_key=kp.public_key,
                expected_aad=b"header-authentic",
            )

    def test_08_audit_ledger_hash_chain_merkle_and_1bit_tamper_detection(self) -> None:
        ledger = AuditLedger(ledger_id="test-audit")
        for idx in range(5):
            ledger.append(
                trace_id="trc-01",
                agent_id=f"agent_{idx}",
                action="step.exec",
                payload={"step": idx, "ok": True},
                timestamp_utc=f"2026-12-15T00:00:0{idx}Z",
            )

        report_ok = ledger.verify_integrity(strict=True)
        self.assertTrue(report_ok.valid)
        self.assertEqual(report_ok.entry_count, 5)
        merkle_before = ledger.compute_merkle_root()

        # Mutate payload in middle entry
        corrupted = AuditLedger.from_dict(ledger.to_dict())
        corrupted.entries[2].payload["ok"] = False
        report_bad = corrupted.verify_integrity(strict=False)
        self.assertFalse(report_bad.valid)
        self.assertEqual(report_bad.corrupted_index, 2)
        with self.assertRaises(LedgerTamperError):
            corrupted.verify_integrity(strict=True)

        # Mutate prev_hash link at entry 3
        broken_chain = AuditLedger.from_dict(ledger.to_dict())
        broken_chain.entries[3].prev_hash = "f" * 64
        report_chain = broken_chain.verify_integrity(strict=False)
        self.assertFalse(report_chain.valid)
        self.assertEqual(report_chain.corrupted_index, 3)

        # Determinism check
        self.assertEqual(merkle_before, ledger.compute_merkle_root())


class TestStateGraphMCPAndRuntime(unittest.IsolatedAsyncioTestCase):
    """Async tests for StateGraph, parallel fan-out, retries, circuit breaker, MCP, and server."""

    async def test_09_deterministic_dag_execution_and_replay_fingerprint(self) -> None:
        graph: StateGraph[dict[str, Any]] = StateGraph(name="linear-dag")
        graph.add_node("a", lambda s: {"val": s["val"] + 2, "steps": s["steps"] + ["a"]})
        graph.add_node("b", lambda s: {"val": s["val"] * 3, "steps": s["steps"] + ["b"]})
        graph.add_node("c", lambda s: {"val": s["val"] - 1, "steps": s["steps"] + ["c"]})
        graph.set_entry_point("a").add_edge("a", "b").add_edge("b", "c").add_edge("c", END)

        init = {"val": 5, "steps": []}
        res1 = await graph.execute(init, trace_id="det-1")
        res2 = await graph.execute(init, trace_id="det-2")

        self.assertEqual(res1.final_state["val"], 20)
        self.assertEqual(res1.visited_order, ["a", "b", "c"])
        self.assertEqual(res1.replay_fingerprint, res2.replay_fingerprint)

    async def test_10_parallel_fanout_concurrency_and_reducer(self) -> None:
        graph: StateGraph[dict[str, Any]] = StateGraph(name="fanout-dag")

        async def branch_one(_: dict[str, Any]) -> dict[str, Any]:
            await asyncio.sleep(0.03)
            return {"tags": ["b1"], "scores": {"b1": 10}}

        async def branch_two(_: dict[str, Any]) -> dict[str, Any]:
            await asyncio.sleep(0.03)
            return {"tags": ["b2"], "scores": {"b2": 25}}

        graph.add_node("start", lambda _: {"tags": ["init"], "scores": {}})
        graph.add_node("branch_1", branch_one)
        graph.add_node("branch_2", branch_two)
        graph.add_node(
            "join",
            lambda s: {"sum_score": sum(s["scores"].values())},
        )
        graph.set_entry_point("start")
        graph.add_parallel_fanout(
            "start", branches=["branch_1", "branch_2"], join_node="join"
        )
        graph.add_edge("join", END)

        t0 = time.perf_counter()
        res = await graph.execute({})
        wall_ms = (time.perf_counter() - t0) * 1000.0

        self.assertEqual(res.final_state["tags"], ["init", "b1", "b2"])
        self.assertEqual(res.final_state["sum_score"], 35)
        # Parallel branches sleeping 30ms each should complete well under 58ms
        self.assertLess(wall_ms, 58.0)

    async def test_11_bounded_cyclic_loop_and_max_cycles_guard(self) -> None:
        graph: StateGraph[dict[str, Any]] = StateGraph(name="cyclic-graph", max_steps=6)
        graph.add_node("worker", lambda s: {"count": s["count"] + 1})
        graph.set_entry_point("worker")
        graph.add_conditional_edges(
            "worker",
            lambda s: "done" if s["count"] >= 3 else "loop",
            {"loop": "worker", "done": END},
        )
        ok_res = await graph.execute({"count": 0})
        self.assertEqual(ok_res.final_state["count"], 3)
        self.assertEqual(ok_res.cycles_executed, 2)

        # Infinite loop must trip MaxCyclesExceededError
        runaway: StateGraph[dict[str, Any]] = StateGraph(name="runaway", max_steps=4)
        runaway.add_node("spin", lambda s: {"count": s["count"] + 1})
        runaway.set_entry_point("spin").add_edge("spin", "spin")
        with self.assertRaises(MaxCyclesExceededError):
            await runaway.execute({"count": 0})

    async def test_12_retry_policy_recovers_from_transient_errors(self) -> None:
        attempts = 0

        async def flaky_node(_: dict[str, Any]) -> dict[str, Any]:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise ConnectionError("Transient upstream timeout")
            return {"recovered": True}

        graph: StateGraph[dict[str, Any]] = StateGraph(name="retry-graph")
        graph.add_node(
            "flaky",
            flaky_node,
            retry_policy=RetryPolicy(max_attempts=3, initial_backoff_seconds=0.001),
        )
        graph.set_entry_point("flaky").add_edge("flaky", END)

        res = await graph.execute({})
        self.assertTrue(res.final_state["recovered"])
        self.assertEqual(attempts, 3)
        statuses = [evt.status for evt in res.trace]
        self.assertEqual(statuses, ["RETRY", "RETRY", "OK"])

    async def test_13_circuit_breaker_trips_open_and_recovers_half_open(self) -> None:
        breaker = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=0.03)
        should_fail = True

        def unstable(_: dict[str, Any]) -> dict[str, Any]:
            if should_fail:
                raise RuntimeError("Downstream overloaded")
            return {"healthy": True}

        graph: StateGraph[dict[str, Any]] = StateGraph(name="cb-graph")
        graph.add_node(
            "svc",
            unstable,
            retry_policy=RetryPolicy(max_attempts=1),
            circuit_breaker=breaker,
        )
        graph.set_entry_point("svc").add_edge("svc", END)

        for _ in range(2):
            with self.assertRaises(RuntimeError):
                await graph.execute({})

        self.assertEqual(breaker.state, CircuitState.OPEN)
        with self.assertRaises(CircuitBreakerOpenError):
            await graph.execute({})

        await asyncio.sleep(0.035)
        self.assertEqual(breaker.state, CircuitState.HALF_OPEN)
        should_fail = False
        res = await graph.execute({})
        self.assertTrue(res.final_state["healthy"])
        self.assertEqual(breaker.state, CircuitState.CLOSED)

    async def test_14_mcp_jsonrpc_initialize_list_and_schema_validation(self) -> None:
        registry: MCPToolRegistry = build_enterprise_mcp_registry()

        init_resp = await registry.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        self.assertEqual(
            init_resp["result"]["serverInfo"]["name"], "sovereign-pqc-agent-fabric"
        )

        list_resp = await registry.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        )
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertIn("corpus.hybrid_search", tool_names)
        self.assertIn("compliance.evaluate_controls", tool_names)

        # Valid tool invocation
        call_ok = await registry.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "corpus.hybrid_search",
                    "arguments": {"query": "NIST FIPS 203 ML-KEM-768", "top_k": 2},
                },
            }
        )
        self.assertFalse(call_ok["result"]["isError"])
        self.assertEqual(len(call_ok["result"]["structuredContent"]["hits"]), 2)

        # Invalid schema arguments (top_k > maximum 5) -> -32602
        call_bad = await registry.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "corpus.hybrid_search",
                    "arguments": {"query": "PQC", "top_k": 99},
                },
            }
        )
        self.assertEqual(call_bad["error"]["code"], ERR_INVALID_PARAMS)

        # Unknown method & malformed JSON
        not_found = await registry.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}
        )
        self.assertEqual(not_found["error"]["code"], ERR_METHOD_NOT_FOUND)

        parse_err = await registry.handle_jsonrpc("{not-valid-json")
        self.assertEqual(parse_err["error"]["code"], ERR_PARSE_ERROR)

    async def test_15_end_to_end_sovereign_triage_and_pqc_audit_bundle(self) -> None:
        runtime = SovereignTriageRuntime()
        bundle_res = await runtime.run_triage(SAMPLE_INCIDENT, require_deep_audit=True)

        plan = bundle_res.execution.final_state["remediation_plan"]
        self.assertEqual(plan["pii_redactions_applied"], 3)
        self.assertNotIn("123-45-6789", plan["sanitized_incident"])
        self.assertNotIn("jane.doe@naic-example.org", plan["sanitized_incident"])
        self.assertTrue(bundle_res.verification.valid)
        self.assertGreaterEqual(bundle_res.verification.entry_count, 8)

    async def test_16_cli_demo_runner_json_mode(self) -> None:
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            summary = await run_demo(benchmark_runs=3, as_json=True)
        self.assertTrue(summary["audit_and_pqc_security"]["pqc_bundle_verified"])
        self.assertTrue(summary["audit_and_pqc_security"]["ciphertext_1bit_flip_rejected"])
        self.assertTrue(summary["audit_and_pqc_security"]["ledger_1bit_mutation_detected"])

    async def test_17_live_async_http_and_mcp_server_integration(self) -> None:
        server = AsyncHTTPFabricServer(host="127.0.0.1", port=0)
        code, health = await _http_wire_request(server, "GET", "/health")
        self.assertEqual(code, 200)
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(health["kem_algorithm"], "ML-KEM-768")

        code, mcp_res = await _http_wire_request(
            server,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(mcp_res["result"]["tools"]), 4)

        code, triage_res = await _http_wire_request(
            server, "POST", "/v1/triage", SAMPLE_INCIDENT
        )
        self.assertEqual(code, 200)
        self.assertTrue(triage_res["audit_verification"]["valid"])

        sealed_bundle_dict = triage_res["sealed_audit_bundle"]
        code, verify_ok = await _http_wire_request(
            server,
            "POST",
            "/v1/audit/verify",
            {"sealed_audit_bundle": sealed_bundle_dict},
        )
        self.assertEqual(code, 200)
        self.assertTrue(verify_ok["valid"])

        # Flip 1 bit in sealed bundle and ensure HTTP /v1/audit/verify returns 422 tamper_detected
        forged = json.loads(json.dumps(sealed_bundle_dict))
        raw_ct = bytearray(base64.b64decode(forged["pqc_envelope"]["ciphertext_b64"]))
        raw_ct[10] ^= 0x04
        forged["pqc_envelope"]["ciphertext_b64"] = base64.b64encode(
            bytes(raw_ct)
        ).decode("ascii")
        code, verify_bad = await _http_wire_request(
            server,
            "POST",
            "/v1/audit/verify",
            {"sealed_audit_bundle": forged},
        )
        self.assertEqual(code, 422)
        self.assertTrue(verify_bad["tamper_detected"])
        self.assertTrue(
            isinstance(
                SealedAuditBundle.from_dict(sealed_bundle_dict), SealedAuditBundle
            )
        )

    async def test_18_http_routing_validation_and_error_semantics(self) -> None:
        server = AsyncHTTPFabricServer(host="127.0.0.1", port=0)
        code_404, _ = await _http_wire_request(server, "GET", "/nonexistent")
        self.assertEqual(code_404, 404)

        code_405, _ = await _http_wire_request(server, "POST", "/health", {})
        self.assertEqual(code_405, 405)

        code_422, err_422 = await _http_wire_request(
            server, "POST", "/v1/triage", {"telemetry": {}}
        )
        self.assertEqual(code_422, 422)
        self.assertIn("incident_summary", err_422["error"])


if __name__ == "__main__":
    unittest.main()
