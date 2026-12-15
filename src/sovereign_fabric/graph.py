"""Typed Async StateGraph Multi-Agent Orchestrator with Parallel Fan-Out & Replay Traces.

Supports deterministic DAG topologies, bounded cyclic feedback loops
(e.g., Critic -> Retriever -> Verifier -> Critic), parallel fan-out/fan-in
execution via asyncio.gather, per-node retry budgets, circuit breakers,
and canonical SHA-256 replay trace logging.
"""

from __future__ import annotations

import asyncio
import copy
import enum
import hashlib
import inspect
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Generic, Mapping, Sequence, TypeVar

S = TypeVar("S", bound=dict[str, Any])

END = "__END__"

NodeHandler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]]
RouterFn = Callable[[dict[str, Any]], str]
ReducerFn = Callable[[dict[str, Any], list[dict[str, Any]]], dict[str, Any]]


def canonical_digest(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over any JSON-serializable state."""
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class CircuitState(str, enum.Enum):
    """Tri-state circuit breaker status."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreakerOpenError(RuntimeError):
    """Raised when a node's circuit breaker is OPEN and rejects execution."""


class MaxCyclesExceededError(RuntimeError):
    """Raised when a cyclic StateGraph exceeds its configured max_steps / max_cycles."""


@dataclass(slots=True)
class RetryPolicy:
    """Bounded retry budget for transient agent/tool failures."""

    max_attempts: int = 3
    initial_backoff_seconds: float = 0.005
    backoff_multiplier: float = 2.0
    max_backoff_seconds: float = 0.1
    timeout_seconds: float | None = 5.0

    def delay_for_attempt(self, attempt_number: int) -> float:
        """Compute deterministic exponential backoff for 1-based attempt_number."""
        if attempt_number <= 1:
            return 0.0
        raw = self.initial_backoff_seconds * (
            self.backoff_multiplier ** (attempt_number - 2)
        )
        return min(raw, self.max_backoff_seconds)


@dataclass(slots=True)
class CircuitBreaker:
    """Stateful circuit breaker protecting flaky downstream LLM or MCP endpoints."""

    failure_threshold: int = 3
    recovery_timeout_seconds: float = 2.0
    _state: CircuitState = field(default=CircuitState.CLOSED, init=False)
    _failure_count: int = field(default=0, init=False)
    _opened_at_monotonic: float = field(default=0.0, init=False)

    @property
    def state(self) -> CircuitState:
        if self._state == CircuitState.OPEN:
            elapsed = time.monotonic() - self._opened_at_monotonic
            if elapsed >= self.recovery_timeout_seconds:
                self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        current = self.state
        return current in (CircuitState.CLOSED, CircuitState.HALF_OPEN)

    def record_success(self) -> None:
        self._failure_count = 0
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failure_count += 1
        if (
            self._state == CircuitState.HALF_OPEN
            or self._failure_count >= self.failure_threshold
        ):
            self._state = CircuitState.OPEN
            self._opened_at_monotonic = time.monotonic()


@dataclass(frozen=True, slots=True)
class TraceEvent:
    """Immutable deterministic trace event for replay auditing."""

    seq: int
    trace_id: str
    node: str
    phase: str
    attempt: int
    input_digest: str
    output_digest: str
    latency_ms: float
    status: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "trace_id": self.trace_id,
            "node": self.node,
            "phase": self.phase,
            "attempt": self.attempt,
            "input_digest": self.input_digest,
            "output_digest": self.output_digest,
            "latency_ms": round(self.latency_ms, 4),
            "status": self.status,
            "error": self.error,
        }


@dataclass(slots=True)
class ExecutionResult:
    """Final output of a StateGraph run with full deterministic trace metadata."""

    trace_id: str
    final_state: dict[str, Any]
    trace: list[TraceEvent]
    visited_order: list[str]
    total_latency_ms: float
    cycles_executed: int

    @property
    def replay_fingerprint(self) -> str:
        """Deterministic SHA-256 fingerprint over node order and state digests."""
        material = [
            f"{evt.seq}:{evt.node}:{evt.input_digest}->{evt.output_digest}:{evt.status}"
            for evt in self.trace
        ]
        return canonical_digest(material)


@dataclass(slots=True)
class _NodeConfig:
    name: str
    handler: NodeHandler
    retry_policy: RetryPolicy
    circuit_breaker: CircuitBreaker | None


@dataclass(slots=True)
class _ParallelFanOut:
    branches: list[str]
    join_node: str
    reducer: ReducerFn


def _default_parallel_reducer(
    base_state: dict[str, Any], branch_outputs: list[dict[str, Any]]
) -> dict[str, Any]:
    """Deterministically merge parallel branch patches in declaration order."""
    merged = copy.deepcopy(base_state)
    for patch in branch_outputs:
        for key, value in patch.items():
            if (
                key in merged
                and isinstance(merged[key], list)
                and isinstance(value, list)
            ):
                existing = list(merged[key])
                for item in value:
                    if item not in existing:
                        existing.append(item)
                merged[key] = existing
            elif (
                key in merged
                and isinstance(merged[key], dict)
                and isinstance(value, dict)
            ):
                combined = dict(merged[key])
                combined.update(value)
                merged[key] = combined
            else:
                merged[key] = copy.deepcopy(value)
    return merged


class StateGraph(Generic[S]):
    """Deterministic async multi-agent state-machine & DAG orchestrator."""

    def __init__(self, *, name: str = "sovereign-state-graph", max_steps: int = 32) -> None:
        if max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        self.name = name
        self.max_steps = max_steps
        self._nodes: dict[str, _NodeConfig] = {}
        self._direct_edges: dict[str, str] = {}
        self._conditional_edges: dict[str, tuple[RouterFn, Mapping[str, str] | None]] = {}
        self._fanouts: dict[str, _ParallelFanOut] = {}
        self._entry_point: str | None = None

    def add_node(
        self,
        name: str,
        handler: NodeHandler,
        *,
        retry_policy: RetryPolicy | None = None,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> "StateGraph[S]":
        if not name or name == END:
            raise ValueError(f"Invalid node name: {name!r}")
        if name in self._nodes:
            raise ValueError(f"Duplicate node registration: {name!r}")
        self._nodes[name] = _NodeConfig(
            name=name,
            handler=handler,
            retry_policy=retry_policy or RetryPolicy(max_attempts=1),
            circuit_breaker=circuit_breaker,
        )
        return self

    def set_entry_point(self, node_name: str) -> "StateGraph[S]":
        self._entry_point = node_name
        return self

    def add_edge(self, source: str, target: str) -> "StateGraph[S]":
        self._direct_edges[source] = target
        return self

    def add_conditional_edges(
        self,
        source: str,
        router: RouterFn,
        path_map: Mapping[str, str] | None = None,
    ) -> "StateGraph[S]":
        self._conditional_edges[source] = (router, path_map)
        return self

    def add_parallel_fanout(
        self,
        source: str,
        *,
        branches: Sequence[str],
        join_node: str,
        reducer: ReducerFn | None = None,
    ) -> "StateGraph[S]":
        if len(branches) < 2:
            raise ValueError("Parallel fan-out requires at least 2 branch nodes.")
        self._fanouts[source] = _ParallelFanOut(
            branches=list(branches),
            join_node=join_node,
            reducer=reducer or _default_parallel_reducer,
        )
        return self

    def validate(self) -> None:
        """Statically validate graph connectivity before execution."""
        if not self._entry_point:
            raise ValueError("Entry point has not been configured.")
        if self._entry_point not in self._nodes:
            raise ValueError(f"Entry point {self._entry_point!r} is not a registered node.")

        for src, dst in self._direct_edges.items():
            if src not in self._nodes:
                raise ValueError(f"Edge source {src!r} is not registered.")
            if dst != END and dst not in self._nodes:
                raise ValueError(f"Edge target {dst!r} is not registered.")

        for src, (_, path_map) in self._conditional_edges.items():
            if src not in self._nodes:
                raise ValueError(f"Conditional edge source {src!r} is not registered.")
            if path_map:
                for label, dst in path_map.items():
                    if dst != END and dst not in self._nodes:
                        raise ValueError(
                            f"Conditional target {dst!r} (label {label!r}) is not registered."
                        )

        for src, fanout in self._fanouts.items():
            if src not in self._nodes:
                raise ValueError(f"Fan-out source {src!r} is not registered.")
            for branch in fanout.branches:
                if branch not in self._nodes:
                    raise ValueError(f"Fan-out branch {branch!r} is not registered.")
            if fanout.join_node != END and fanout.join_node not in self._nodes:
                raise ValueError(f"Fan-out join_node {fanout.join_node!r} is not registered.")

    async def _invoke_single_node(
        self,
        node_cfg: _NodeConfig,
        input_state: dict[str, Any],
        *,
        trace_id: str,
        seq_counter: list[int],
        trace_sink: list[TraceEvent],
        phase: str = "sequential",
        on_event: Callable[[TraceEvent, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        cb = node_cfg.circuit_breaker
        if cb is not None and not cb.allow_request():
            seq_counter[0] += 1
            in_digest = canonical_digest(input_state)
            err_msg = f"Circuit breaker OPEN for node '{node_cfg.name}'"
            evt = TraceEvent(
                seq=seq_counter[0],
                trace_id=trace_id,
                node=node_cfg.name,
                phase=phase,
                attempt=0,
                input_digest=in_digest,
                output_digest=in_digest,
                latency_ms=0.0,
                status="CIRCUIT_OPEN",
                error=err_msg,
            )
            trace_sink.append(evt)
            if on_event:
                on_event(evt, input_state)
            raise CircuitBreakerOpenError(err_msg)

        policy = node_cfg.retry_policy
        in_digest = canonical_digest(input_state)
        last_exc: BaseException | None = None

        for attempt in range(1, policy.max_attempts + 1):
            backoff = policy.delay_for_attempt(attempt)
            if backoff > 0:
                await asyncio.sleep(backoff)

            isolated_input = copy.deepcopy(input_state)
            t0 = time.perf_counter()
            try:
                maybe_coro = node_cfg.handler(isolated_input)
                if inspect.isawaitable(maybe_coro):
                    if policy.timeout_seconds is not None:
                        patch = await asyncio.wait_for(
                            maybe_coro, timeout=policy.timeout_seconds
                        )
                    else:
                        patch = await maybe_coro
                else:
                    patch = maybe_coro

                if not isinstance(patch, dict):
                    raise TypeError(
                        f"Node '{node_cfg.name}' must return a dict state patch, got {type(patch).__name__}"
                    )

                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                next_state = copy.deepcopy(input_state)
                next_state.update(copy.deepcopy(patch))
                out_digest = canonical_digest(next_state)

                if cb is not None:
                    cb.record_success()

                seq_counter[0] += 1
                evt = TraceEvent(
                    seq=seq_counter[0],
                    trace_id=trace_id,
                    node=node_cfg.name,
                    phase=phase,
                    attempt=attempt,
                    input_digest=in_digest,
                    output_digest=out_digest,
                    latency_ms=elapsed_ms,
                    status="OK",
                )
                trace_sink.append(evt)
                if on_event:
                    on_event(evt, next_state)
                return patch

            except Exception as exc:  # noqa: BLE001
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                last_exc = exc
                if cb is not None:
                    cb.record_failure()

                seq_counter[0] += 1
                status = "RETRY" if attempt < policy.max_attempts else "FAILED"
                evt = TraceEvent(
                    seq=seq_counter[0],
                    trace_id=trace_id,
                    node=node_cfg.name,
                    phase=phase,
                    attempt=attempt,
                    input_digest=in_digest,
                    output_digest=in_digest,
                    latency_ms=elapsed_ms,
                    status=status,
                    error=f"{type(exc).__name__}: {exc}",
                )
                trace_sink.append(evt)
                if on_event:
                    on_event(evt, input_state)

        assert last_exc is not None
        raise last_exc

    def _resolve_next_node(self, current: str, state: dict[str, Any]) -> str:
        if current in self._conditional_edges:
            router, path_map = self._conditional_edges[current]
            route_key = router(state)
            if path_map is not None:
                if route_key not in path_map:
                    raise KeyError(
                        f"Router at '{current}' returned unmapped route key {route_key!r}"
                    )
                return path_map[route_key]
            return route_key

        if current in self._direct_edges:
            return self._direct_edges[current]

        return END

    async def execute(
        self,
        initial_state: Mapping[str, Any],
        *,
        trace_id: str | None = None,
        on_event: Callable[[TraceEvent, dict[str, Any]], None] | None = None,
    ) -> ExecutionResult:
        """Execute the StateGraph asynchronously from entry_point to END."""
        self.validate()
        assert self._entry_point is not None

        run_trace_id = trace_id or f"trc-{uuid.uuid4().hex[:16]}"
        state: dict[str, Any] = copy.deepcopy(dict(initial_state))
        trace_events: list[TraceEvent] = []
        visited_order: list[str] = []
        visit_counts: dict[str, int] = {}
        seq_counter = [0]
        cycles_executed = 0

        current: str = self._entry_point
        steps = 0
        run_t0 = time.perf_counter()

        while current != END:
            steps += 1
            if steps > self.max_steps:
                raise MaxCyclesExceededError(
                    f"StateGraph '{self.name}' exceeded max_steps={self.max_steps} at node '{current}'."
                )

            visit_counts[current] = visit_counts.get(current, 0) + 1
            if visit_counts[current] > 1:
                cycles_executed += 1

            node_cfg = self._nodes[current]
            visited_order.append(current)
            patch = await self._invoke_single_node(
                node_cfg,
                state,
                trace_id=run_trace_id,
                seq_counter=seq_counter,
                trace_sink=trace_events,
                phase="sequential",
                on_event=on_event,
            )
            state.update(copy.deepcopy(patch))

            # Check if current node triggers a parallel fan-out stage
            if current in self._fanouts:
                fanout = self._fanouts[current]
                steps += 1
                if steps > self.max_steps:
                    raise MaxCyclesExceededError(
                        f"StateGraph '{self.name}' exceeded max_steps={self.max_steps} during fan-out from '{current}'."
                    )

                snapshot_for_branches = copy.deepcopy(state)
                branch_traces: list[list[TraceEvent]] = [
                    [] for _ in fanout.branches
                ]

                async def _run_branch(idx: int, branch_name: str) -> dict[str, Any]:
                    b_cfg = self._nodes[branch_name]
                    local_seq = [0]
                    return await self._invoke_single_node(
                        b_cfg,
                        snapshot_for_branches,
                        trace_id=run_trace_id,
                        seq_counter=local_seq,
                        trace_sink=branch_traces[idx],
                        phase=f"parallel:{current}",
                        on_event=None,
                    )

                branch_patches = await asyncio.gather(
                    *(
                        _run_branch(i, b_name)
                        for i, b_name in enumerate(fanout.branches)
                    )
                )

                # Commit parallel trace events in deterministic branch declaration order
                for i, b_name in enumerate(fanout.branches):
                    visited_order.append(b_name)
                    visit_counts[b_name] = visit_counts.get(b_name, 0) + 1
                    for raw_evt in branch_traces[i]:
                        seq_counter[0] += 1
                        ordered_evt = TraceEvent(
                            seq=seq_counter[0],
                            trace_id=raw_evt.trace_id,
                            node=raw_evt.node,
                            phase=raw_evt.phase,
                            attempt=raw_evt.attempt,
                            input_digest=raw_evt.input_digest,
                            output_digest=raw_evt.output_digest,
                            latency_ms=raw_evt.latency_ms,
                            status=raw_evt.status,
                            error=raw_evt.error,
                        )
                        trace_events.append(ordered_evt)
                        if on_event:
                            preview_state = copy.deepcopy(snapshot_for_branches)
                            preview_state.update(copy.deepcopy(branch_patches[i]))
                            on_event(ordered_evt, preview_state)

                state = fanout.reducer(snapshot_for_branches, list(branch_patches))
                current = fanout.join_node
            else:
                current = self._resolve_next_node(current, state)

        total_ms = (time.perf_counter() - run_t0) * 1000.0
        return ExecutionResult(
            trace_id=run_trace_id,
            final_state=state,
            trace=trace_events,
            visited_order=visited_order,
            total_latency_ms=total_ms,
            cycles_executed=cycles_executed,
        )
