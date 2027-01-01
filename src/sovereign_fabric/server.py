"""Zero-Dependency Async HTTP/1.1 & MCP JSON-RPC 2.0 Service.

Exposes:
- `GET  /health`          -> Runtime health, PQC KEM provider, and registered MCP tools
- `POST /mcp`             -> Model Context Protocol JSON-RPC 2.0 endpoint
- `POST /v1/triage`       -> Execute multi-agent StateGraph + PQC-sealed audit ledger
- `POST /v1/audit/verify` -> Open ML-KEM-768 audit bundle & verify hash-chain/Merkle integrity

Also provides an optional `create_fastapi_app()` factory when `fastapi` is installed.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .agents import SovereignTriageRuntime
from .audit_ledger import AuditLedger, LedgerTamperError, SealedAuditBundle
from .cbom import build_cyclonedx_cbom, scan_path_for_cbom
from .cross_carrier_taint import CrossCarrierTaintEngine, SinkInvocationProposal
from .multimodal_sanitizer import UnsafeSVGPayloadError, sanitize_svg
from .pqc_envelope import EnvelopeAuthenticationError, SUITE_ID_HYBRID_MLKEM768

_HTTP_STATUS_TEXT: dict[int, str] = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    422: "Unprocessable Entity",
    500: "Internal Server Error",
}


@dataclass(slots=True)
class SovereignFabricService:
    """Transport-agnostic async router backing both asyncio HTTP and ASGI/FastAPI."""

    runtime: SovereignTriageRuntime = field(default_factory=SovereignTriageRuntime)

    async def dispatch(
        self, method: str, path: str, body: bytes = b""
    ) -> tuple[int, dict[str, Any]]:
        clean_path = urlsplit(path).path.rstrip("/") or "/"
        upper_method = method.upper()

        if clean_path == "/health":
            if upper_method != "GET":
                return 405, {"error": "Method not allowed"}
            assert self.runtime.keypair is not None
            return 200, {
                "status": "healthy",
                "service": "sovereign-pqc-agent-fabric",
                "version": __version__,
                "pqc_suite": SUITE_ID_HYBRID_MLKEM768,
                "kem_algorithm": self.runtime.envelope.kem.algorithm,
                "kem_provider": self.runtime.envelope.kem.provider_name,
                "active_key_id": self.runtime.keypair.key_id,
                "mcp_tools": [t["name"] for t in self.runtime.registry.list_tools()],
            }

        if clean_path == "/mcp":
            if upper_method != "POST":
                return 405, {"error": "Method not allowed"}
            rpc_resp = await self.runtime.registry.handle_jsonrpc(
                body.decode("utf-8", errors="replace")
            )
            return 200, rpc_resp

        if clean_path == "/v1/triage":
            if upper_method != "POST":
                return 405, {"error": "Method not allowed"}
            try:
                payload = json.loads(body.decode("utf-8")) if body else {}
            except json.JSONDecodeError as exc:
                return 400, {"error": f"Malformed JSON payload: {exc}"}
            if not isinstance(payload, dict) or "incident_summary" not in payload:
                return 422, {"error": "Missing required string field 'incident_summary'."}

            bundle_res = await self.runtime.run_triage(
                payload,
                require_deep_audit=bool(payload.get("require_deep_audit", True)),
            )
            return 200, {
                "trace_id": bundle_res.execution.trace_id,
                "replay_fingerprint": bundle_res.execution.replay_fingerprint,
                "visited_order": bundle_res.execution.visited_order,
                "cycles_executed": bundle_res.execution.cycles_executed,
                "total_latency_ms": round(bundle_res.execution.total_latency_ms, 3),
                "remediation_plan": bundle_res.execution.final_state.get(
                    "remediation_plan"
                ),
                "critic_verdict": bundle_res.execution.final_state.get("critic_verdict"),
                "critic_quality_score": bundle_res.execution.final_state.get(
                    "critic_quality_score"
                ),
                "audit_verification": bundle_res.verification.to_dict(),
                "sealed_audit_bundle": bundle_res.sealed_bundle.to_dict(),
            }

        if clean_path == "/v1/audit/verify":
            if upper_method != "POST":
                return 405, {"error": "Method not allowed"}
            try:
                raw = json.loads(body.decode("utf-8"))
                bundle = SealedAuditBundle.from_dict(
                    raw.get("sealed_audit_bundle", raw)
                )
            except Exception as exc:  # noqa: BLE001
                return 400, {"valid": False, "error": f"Invalid bundle format: {exc}"}

            assert self.runtime.keypair is not None
            try:
                _, report = AuditLedger.open_and_verify_pqc_bundle(
                    bundle, self.runtime.envelope, self.runtime.keypair
                )
                return 200, {"valid": True, "verification": report.to_dict()}
            except (EnvelopeAuthenticationError, LedgerTamperError) as exc:
                return 422, {"valid": False, "tamper_detected": True, "reason": str(exc)}

        if clean_path == "/v1/cbom/scan":
            if upper_method != "POST":
                return 405, {"error": "Method not allowed"}
            try:
                req_obj = json.loads(body.decode("utf-8")) if body else {}
            except json.JSONDecodeError as exc:
                return 400, {"error": f"Malformed JSON payload: {exc}"}
            target_path = req_obj.get("target_path")
            if not isinstance(target_path, str) or not target_path.strip():
                return 422, {"error": "Missing required string field 'target_path'."}
            try:
                import pathlib

                findings = scan_path_for_cbom(target_path)
                cbom_doc = build_cyclonedx_cbom(
                    pathlib.Path(target_path).resolve().name,
                    findings,
                    as_of=req_obj.get("as_of"),
                    jurisdiction_filter=str(req_obj.get("jurisdiction", "ALL")),
                )
                return 200, cbom_doc
            except FileNotFoundError as exc:
                return 404, {"error": str(exc)}

        if clean_path == "/v1/security/cross-carrier/evaluate":
            if upper_method != "POST":
                return 405, {"error": "Method not allowed"}
            try:
                req_obj = json.loads(body.decode("utf-8")) if body else {}
            except json.JSONDecodeError as exc:
                return 400, {"error": f"Malformed JSON payload: {exc}"}
            artifacts_raw = req_obj.get("artifacts")
            proposal_raw = req_obj.get("proposal")
            if not isinstance(artifacts_raw, list) or not isinstance(proposal_raw, dict):
                return 422, {"error": "Expected 'artifacts' list and 'proposal' object."}
            try:
                engine = CrossCarrierTaintEngine(
                    session_id=str(req_obj.get("session_id", "http-session")),
                    turn_id=str(req_obj.get("turn_id", "turn-0001")),
                )
                for item in artifacts_raw:
                    engine.ingest_artifact(
                        artifact_id=str(item["artifact_id"]),
                        carrier=str(item["carrier"]),
                        source_id=str(item.get("source_id", item["artifact_id"])),
                        content=str(item.get("content", "")),
                        capabilities=list(item.get("capabilities", [])),
                        parent_artifact_ids=list(item.get("parent_artifact_ids", [])),
                    )
                prop = SinkInvocationProposal(
                    proposal_id=str(proposal_raw.get("proposal_id", "prop-0001")),
                    sink=str(proposal_raw["sink"]),
                    target_resource=str(proposal_raw["target_resource"]),
                    input_artifact_ids=tuple(proposal_raw["input_artifact_ids"]),
                    trusted_user_approval_digest=proposal_raw.get("trusted_user_approval_digest"),
                )
                decision = engine.evaluate_proposal(prop)
                return 200, decision.to_dict()
            except (KeyError, ValueError, PermissionError) as exc:
                return 422, {"error": str(exc)}

        if clean_path == "/v1/security/multimodal/sanitize-svg":
            if upper_method != "POST":
                return 405, {"error": "Method not allowed"}
            try:
                req_obj = json.loads(body.decode("utf-8")) if body else {}
            except json.JSONDecodeError as exc:
                return 400, {"error": f"Malformed JSON payload: {exc}"}
            svg_text = req_obj.get("svg")
            if not isinstance(svg_text, str) or not svg_text.strip():
                return 422, {"error": "Missing required string field 'svg'."}
            try:
                rep = sanitize_svg(
                    svg_text,
                    coord_precision=int(req_obj.get("coord_precision", 2)),
                    color_quant_step=int(req_obj.get("color_quant_step", 4)),
                )
                return 200, rep.to_dict()
            except UnsafeSVGPayloadError as exc:
                return 422, {"error": str(exc)}

        return 404, {"error": f"Route not found: {clean_path}"}


class AsyncHTTPFabricServer:
    """Lightweight asyncio HTTP/1.1 server requiring zero external packages."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        service: SovereignFabricService | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.service = service or SovereignFabricService()
        self._server: asyncio.AbstractServer | None = None

    @property
    def bound_port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            header_bytes = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=5.0
            )
            header_text = header_bytes.decode("iso-8859-1")
            lines = header_text.split("\r\n")
            request_line = lines[0].split(" ")
            if len(request_line) < 2:
                await self._write_json(writer, 400, {"error": "Malformed request line"})
                return

            method, path = request_line[0], request_line[1]
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            content_len = int(headers.get("content-length", "0"))
            if content_len > 4 * 1024 * 1024:
                await self._write_json(writer, 400, {"error": "Payload exceeds 4MB limit"})
                return

            body = (
                await asyncio.wait_for(reader.readexactly(content_len), timeout=5.0)
                if content_len > 0
                else b""
            )
            status, resp_obj = await self.service.dispatch(method, path, body)
            await self._write_json(writer, status, resp_obj)
        except asyncio.TimeoutError:
            await self._write_json(writer, 400, {"error": "Request timeout"})
        except asyncio.IncompleteReadError:
            pass
        except Exception as exc:  # noqa: BLE001
            await self._write_json(writer, 500, {"error": f"Internal server error: {exc}"})
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    async def _write_json(
        writer: asyncio.StreamWriter, status: int, payload: dict[str, Any]
    ) -> None:
        encoded = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        reason = _HTTP_STATUS_TEXT.get(status, "OK")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(encoded)}\r\n"
            f"Connection: close\r\n"
            f"X-PQC-Suite: {SUITE_ID_HYBRID_MLKEM768}\r\n"
            f"\r\n"
        ).encode("ascii")
        writer.write(head + encoded)
        await writer.drain()

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self.port
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None


def create_fastapi_app(service: SovereignFabricService | None = None) -> Any:
    """Optional FastAPI ASGI adapter when `fastapi` is installed in the environment."""
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse

    svc = service or SovereignFabricService()
    app = FastAPI(
        title="Sovereign PQC Agent Fabric",
        version=__version__,
        description="Multi-Agent StateGraph + MCP JSON-RPC + NIST FIPS 203/204/205 & CycloneDX 1.6 CBOM Service",
    )

    @app.get("/health")
    async def health() -> JSONResponse:
        code, data = await svc.dispatch("GET", "/health")
        return JSONResponse(status_code=code, content=data)

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> JSONResponse:
        code, data = await svc.dispatch("POST", "/mcp", await request.body())
        return JSONResponse(status_code=code, content=data)

    @app.post("/v1/triage")
    async def triage_endpoint(request: Request) -> JSONResponse:
        code, data = await svc.dispatch("POST", "/v1/triage", await request.body())
        return JSONResponse(status_code=code, content=data)

    @app.post("/v1/audit/verify")
    async def verify_endpoint(request: Request) -> JSONResponse:
        code, data = await svc.dispatch("POST", "/v1/audit/verify", await request.body())
        return JSONResponse(status_code=code, content=data)

    return app
