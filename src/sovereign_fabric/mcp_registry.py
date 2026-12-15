"""Model Context Protocol (MCP) Compatible JSON-RPC 2.0 Tool Registry.

Provides zero-dependency JSON Schema input validation, structured tool
discovery (`tools/list`), deterministic dispatch (`tools/call`), policy tags,
and full JSON-RPC 2.0 protocol handling (`initialize`, `ping`, `tools/*`).
"""

from __future__ import annotations

import inspect
import json
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

ToolCallable = Callable[[dict[str, Any]], Awaitable[Any] | Any]

JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2025-03-26"

# Standard JSON-RPC 2.0 error codes
ERR_PARSE_ERROR = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL_ERROR = -32603


class SchemaValidationError(ValueError):
    """Raised when tool arguments violate the registered JSON Schema."""


@dataclass(frozen=True, slots=True)
class MCPToolDefinition:
    """Structured MCP tool descriptor with JSON Schema and governance metadata."""

    name: str
    description: str
    input_schema: dict[str, Any]
    handler: ToolCallable
    tags: tuple[str, ...] = ()
    read_only: bool = True

    def to_mcp_descriptor(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "readOnlyHint": self.read_only,
                "tags": list(self.tags),
            },
        }


def validate_json_schema(instance: Any, schema: dict[str, Any], path: str = "$") -> None:
    """Validate an input payload against a subset of Draft 2020-12 JSON Schema."""
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(instance, dict):
            raise SchemaValidationError(
                f"{path}: expected object, got {type(instance).__name__}"
            )
        required_fields = schema.get("required", [])
        for req in required_fields:
            if req not in instance:
                raise SchemaValidationError(f"{path}: missing required field '{req}'")

        properties = schema.get("properties", {})
        additional_allowed = schema.get("additionalProperties", True)
        for key, val in instance.items():
            if key in properties:
                validate_json_schema(val, properties[key], path=f"{path}.{key}")
            elif additional_allowed is False:
                raise SchemaValidationError(
                    f"{path}: unexpected additional property '{key}'"
                )

    elif expected_type == "string":
        if not isinstance(instance, str):
            raise SchemaValidationError(
                f"{path}: expected string, got {type(instance).__name__}"
            )
        min_len = schema.get("minLength")
        if min_len is not None and len(instance) < min_len:
            raise SchemaValidationError(
                f"{path}: string length {len(instance)} < minLength {min_len}"
            )

    elif expected_type == "integer":
        if isinstance(instance, bool) or not isinstance(instance, int):
            raise SchemaValidationError(
                f"{path}: expected integer, got {type(instance).__name__}"
            )
        if "minimum" in schema and instance < schema["minimum"]:
            raise SchemaValidationError(
                f"{path}: value {instance} < minimum {schema['minimum']}"
            )
        if "maximum" in schema and instance > schema["maximum"]:
            raise SchemaValidationError(
                f"{path}: value {instance} > maximum {schema['maximum']}"
            )

    elif expected_type == "number":
        if isinstance(instance, bool) or not isinstance(instance, (int, float)):
            raise SchemaValidationError(
                f"{path}: expected number, got {type(instance).__name__}"
            )
        if "minimum" in schema and instance < schema["minimum"]:
            raise SchemaValidationError(
                f"{path}: value {instance} < minimum {schema['minimum']}"
            )
        if "maximum" in schema and instance > schema["maximum"]:
            raise SchemaValidationError(
                f"{path}: value {instance} > maximum {schema['maximum']}"
            )

    elif expected_type == "boolean":
        if not isinstance(instance, bool):
            raise SchemaValidationError(
                f"{path}: expected boolean, got {type(instance).__name__}"
            )

    elif expected_type == "array":
        if not isinstance(instance, list):
            raise SchemaValidationError(
                f"{path}: expected array, got {type(instance).__name__}"
            )
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, elem in enumerate(instance):
                validate_json_schema(elem, item_schema, path=f"{path}[{idx}]")

    if "enum" in schema and instance not in schema["enum"]:
        raise SchemaValidationError(
            f"{path}: value {instance!r} not in allowed enum {schema['enum']!r}"
        )


@dataclass(slots=True)
class MCPToolRegistry:
    """Server-side MCP JSON-RPC 2.0 tool registry and dispatcher."""

    server_name: str = "sovereign-pqc-agent-fabric"
    server_version: str = "1.0.0"
    _tools: dict[str, MCPToolDefinition] = field(default_factory=dict, init=False)
    _call_metrics: list[dict[str, Any]] = field(default_factory=list, init=False)

    def register(
        self,
        *,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        handler: ToolCallable,
        tags: SequenceType = (),
        read_only: bool = True,
    ) -> MCPToolDefinition:
        if not name:
            raise ValueError("Tool name must be non-empty.")
        if name in self._tools:
            raise ValueError(f"MCP tool '{name}' is already registered.")
        tool = MCPToolDefinition(
            name=name,
            description=description,
            input_schema=input_schema,
            handler=handler,
            tags=tuple(tags),
            read_only=read_only,
        )
        self._tools[name] = tool
        return tool

    @property
    def call_metrics(self) -> list[dict[str, Any]]:
        return list(self._call_metrics)

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            self._tools[name].to_mcp_descriptor()
            for name in sorted(self._tools.keys())
        ]

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Validate arguments and execute a registered MCP tool directly."""
        if name not in self._tools:
            raise KeyError(f"Unknown MCP tool: {name!r}")

        tool = self._tools[name]
        args = arguments if arguments is not None else {}
        validate_json_schema(args, tool.input_schema)

        t0 = time.perf_counter()
        raw = tool.handler(args)
        result = await raw if inspect.isawaitable(raw) else raw
        latency_ms = (time.perf_counter() - t0) * 1000.0

        self._call_metrics.append(
            {
                "tool": name,
                "latency_ms": round(latency_ms, 4),
                "read_only": tool.read_only,
            }
        )
        return {
            "tool": name,
            "result": result,
            "latency_ms": round(latency_ms, 4),
        }

    async def handle_jsonrpc(self, payload: str | bytes | dict[str, Any]) -> dict[str, Any]:
        """Process an MCP JSON-RPC 2.0 request envelope and return a JSON-RPC response."""
        req_id: Any = None
        if isinstance(payload, (str, bytes)):
            try:
                request = json.loads(payload)
            except json.JSONDecodeError as exc:
                return _error_envelope(None, ERR_PARSE_ERROR, f"Invalid JSON: {exc}")
        elif isinstance(payload, dict):
            request = payload
        else:
            return _error_envelope(None, ERR_INVALID_REQUEST, "Payload must be a JSON object.")

        if not isinstance(request, dict) or request.get("jsonrpc") != JSONRPC_VERSION:
            return _error_envelope(
                request.get("id") if isinstance(request, dict) else None,
                ERR_INVALID_REQUEST,
                "Invalid JSON-RPC 2.0 envelope.",
            )

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if not isinstance(method, str) or not isinstance(params, dict):
            return _error_envelope(
                req_id, ERR_INVALID_REQUEST, "Request 'method' must be string and 'params' an object."
            )

        if method == "initialize":
            return _result_envelope(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": self.server_name,
                        "version": self.server_version,
                    },
                },
            )

        if method == "ping":
            return _result_envelope(req_id, {"ok": True})

        if method == "tools/list":
            return _result_envelope(req_id, {"tools": self.list_tools()})

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            if not isinstance(tool_name, str) or not tool_name:
                return _error_envelope(
                    req_id, ERR_INVALID_PARAMS, "Missing required string parameter 'name'."
                )
            if not isinstance(tool_args, dict):
                return _error_envelope(
                    req_id, ERR_INVALID_PARAMS, "Parameter 'arguments' must be a JSON object."
                )
            try:
                outcome = await self.call_tool(tool_name, tool_args)
                serialized = json.dumps(outcome["result"], sort_keys=True)
                return _result_envelope(
                    req_id,
                    {
                        "content": [{"type": "text", "text": serialized}],
                        "structuredContent": outcome["result"],
                        "isError": False,
                        "_meta": {"latency_ms": outcome["latency_ms"]},
                    },
                )
            except KeyError as exc:
                return _error_envelope(req_id, ERR_METHOD_NOT_FOUND, str(exc))
            except SchemaValidationError as exc:
                return _error_envelope(req_id, ERR_INVALID_PARAMS, str(exc))
            except Exception as exc:  # noqa: BLE001
                return _error_envelope(
                    req_id, ERR_INTERNAL_ERROR, f"Tool execution error: {exc}"
                )

        return _error_envelope(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}")


SequenceType = tuple[str, ...] | list[str]


def _result_envelope(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}


def _error_envelope(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": req_id,
        "error": {"code": code, "message": message},
    }
