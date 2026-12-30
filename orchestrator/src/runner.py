"""Deterministic ARC MCP runner + CLI (--mock / --live) for Approach A."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .mcp_client import ArcMcpClient, McpClientError, ToolCallResult, TransportFn
from .policy import (
    ALLOWED_BASE_TOOLS,
    AttemptLedger,
    MAX_SCROLLS,
    PolicyViolation,
    ToolRegistry,
    assert_node_found,
    compute_draft_hash,
    enforce_scroll_limit,
    inspect_screen_state,
    is_sensitive_action,
    resolve_tool_prefix,
    validate_tool_call,
)
from .telemetry import (
    SecretRedactor,
    TelemetryRecord,
    TelemetryWriter,
    summarize_latencies,
)


@dataclass(frozen=True)
class StepSpec:
    """Single deterministic step in an orchestrator DAG."""

    step_id: str
    tool: str
    arguments: dict[str, Any]
    target_metadata: dict[str, Any] | None = None
    approval_hash: str | None = None
    action_key: str | None = None


@dataclass(frozen=True)
class RunResult:
    """Result summary returned by DeterministicRunner."""

    run_id: str
    status: str
    steps_executed: int
    error_code: str | None
    server_version: str
    target_kind: str
    trace_path: str
    summary: dict[str, Any]
    error_detail: str | None = None


def build_mock_settings_transport(
    *,
    prefix: str = "",
    include_shell_tool: bool = False,
    sse_mode: bool = False,
    server_version: str = "1.14.0-dev.76+d90a13e8",
    screen_override_text: str | None = None,
) -> TransportFn:
    """Build an offline mocked Streamable HTTP POST /mcp transport."""
    tool_names = [f"{prefix}{name}" for name in sorted(ALLOWED_BASE_TOOLS)]
    if include_shell_tool:
        tool_names.append(f"{prefix}android_shell_exec")

    default_top_screen = (
        "note:flags: on=onscreen off=offscreen clk=clickable lclk=longClickable "
        "foc=focusable scr=scrollable edt=editable ena=enabled pwd=password\n"
        "node_001 TextView [on,ena] text=\"Settings\"\n"
        "node_002 LinearLayout [on,clk,ena] text=\"Network & internet\"\n"
        "node_003 LinearLayout [off,clk,ena] text=\"Battery\""
    )
    default_bottom_screen = (
        "note:flags: on=onscreen off=offscreen clk=clickable lclk=longClickable "
        "foc=focusable scr=scrollable edt=editable ena=enabled pwd=password\n"
        "node_010 TextView [on,ena] text=\"Battery\"\n"
        "node_011 TextView [on,ena] text=\"Apps\""
    )
    screen_calls = 0

    def _encode_response(rpc_id: Any, result: dict[str, Any]) -> tuple[int, dict[str, str], str]:
        envelope = {"jsonrpc": "2.0", "id": rpc_id, "result": result}
        headers = {"Mcp-Session-Id": "mock-session-001"}
        if sse_mode:
            headers["Content-Type"] = "text/event-stream"
            return 200, headers, f"event: message\ndata: {json.dumps(envelope)}\n\n"
        headers["Content-Type"] = "application/json"
        return 200, headers, json.dumps(envelope)

    def _transport(
        _url: str,
        _headers: dict[str, str],
        payload: dict[str, Any],
        _timeout_sec: float,
    ) -> tuple[int, dict[str, str], str]:
        nonlocal screen_calls
        method = payload.get("method")
        rpc_id = payload.get("id")
        if method == "initialize":
            return _encode_response(
                rpc_id,
                {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": "android-remote-control-mcp", "version": server_version},
                    "capabilities": {"tools": {}},
                },
            )
        if method == "tools/list":
            return _encode_response(
                rpc_id,
                {"tools": [{"name": name} for name in tool_names]},
            )
        if method == "tools/call":
            params = payload.get("params", {})
            tname = str(params.get("name", ""))
            base = tname[len(prefix) :] if prefix and tname.startswith(prefix) else tname
            if base == "android_open_app":
                pkg = params.get("arguments", {}).get("package_id", "")
                return _encode_response(
                    rpc_id,
                    {"content": [{"type": "text", "text": f"Application '{pkg}' launched successfully."}]},
                )
            if base == "android_wait_for_node":
                wait_payload = {
                    "found": True,
                    "elapsedMs": 120,
                    "attempts": 1,
                    "node": {"node_id": "node_001", "text": "Settings", "flags": ["on", "ena"]},
                }
                return _encode_response(
                    rpc_id,
                    {"content": [{"type": "text", "text": json.dumps(wait_payload)}]},
                )
            if base == "android_scroll_to_node":
                return _encode_response(
                    rpc_id,
                    {"content": [{"type": "text", "text": "Scrolled to node 'node_010' (2 scroll(s))"}]},
                )
            if base == "android_get_screen_state":
                screen_calls += 1
                if screen_override_text is not None:
                    txt = screen_override_text
                else:
                    txt = default_top_screen if screen_calls == 1 else default_bottom_screen
                return _encode_response(
                    rpc_id,
                    {"content": [{"type": "text", "text": txt}]},
                )
            if base == "android_click_node":
                node_ref = params.get("arguments", {}).get("node_id") or params.get("arguments", {}).get("value")
                return _encode_response(
                    rpc_id,
                    {"content": [{"type": "text", "text": f"Click performed on node '{node_ref}'"}]},
                )
            return _encode_response(
                rpc_id,
                {"isError": True, "content": [{"type": "text", "text": f"Unsupported mock tool: {tname}"}]},
            )
        return 400, {"Content-Type": "application/json"}, json.dumps({"error": {"message": "Unknown method"}})

    return _transport


_SETTINGS_ROOT_ANCHORS = (
    "network & internet",
    "connected devices",
    "apps",
    "notifications",
    "battery",
    "display",
    "sound & vibration",
    "security & privacy",
    "system",
)


def detect_settings_subpage(screen_text: str) -> bool:
    """Return True when Android Settings screen text lacks root anchors (subpage resume)."""
    lowered = (screen_text or "").lower()
    hits = sum(1 for anchor in _SETTINGS_ROOT_ANCHORS if anchor in lowered)
    return hits < 2


def settings_smoke_steps() -> list[StepSpec]:
    """Read-only, zero-submit 5 UI calls following initialize (6 JSONL rows total)."""
    return [
        StepSpec(
            step_id="step-2-open-settings",
            tool="android_open_app",
            arguments={"package_id": "com.android.settings"},
        ),
        StepSpec(
            step_id="step-3-wait-settings",
            tool="android_wait_for_node",
            arguments={"by": "text", "value": "Settings", "timeout": 2500},
        ),
        StepSpec(
            step_id="step-4-screen-top",
            tool="android_get_screen_state",
            arguments={
                "include_screenshot": False,
                "include_offscreen": True,
                "include_hierarchy": True,
            },
        ),
        StepSpec(
            step_id="step-5-scroll-battery",
            tool="android_scroll_to_node",
            arguments={"by": "text", "value": "Battery", "direction": "down"},
        ),
        StepSpec(
            step_id="step-6-screen-bottom",
            tool="android_get_screen_state",
            arguments={
                "include_screenshot": False,
                "include_offscreen": True,
                "include_hierarchy": True,
            },
        ),
    ]


class DeterministicRunner:
    """Executes allowlisted MCP steps with fail-closed policy, HITL, and JSONL telemetry."""

    def __init__(
        self,
        *,
        client: ArcMcpClient,
        telemetry: TelemetryWriter,
        ledger: AttemptLedger,
        strict_tool_check: bool = True,
        run_id: str | None = None,
    ) -> None:
        self.client = client
        self.telemetry = telemetry
        self.ledger = ledger
        self.strict_tool_check = strict_tool_check
        self.run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
        self.registry: ToolRegistry | None = None
        self._scroll_total = 0

    def _emit(
        self,
        *,
        step_id: str,
        tool: str,
        latency_ms: float,
        status: str,
        error_code: str | None = None,
        llm_tokens: int = 0,
    ) -> dict[str, Any]:
        return self.telemetry.emit(
            TelemetryRecord(
                run_id=self.run_id,
                step_id=step_id,
                tool=tool,
                latency_ms=latency_ms,
                status=status,
                llm_tokens=llm_tokens,
                error_code=error_code,
                server_version=self.client.server_version,
                target_kind=self.client.target_kind,
            )
        )

    def initialize_and_preflight(self, step_id: str = "step-1-initialize") -> ToolRegistry:
        t0 = time.perf_counter()
        try:
            self.client.initialize()
            discovered = self.client.list_tools()
            registry = resolve_tool_prefix(
                discovered,
                strict_tool_check=self.strict_tool_check,
                step_id=step_id,
            )
            self.registry = registry
            latency = (time.perf_counter() - t0) * 1000.0
            self._emit(step_id=step_id, tool="initialize", latency_ms=latency, status="ok")
            return registry
        except (PolicyViolation, McpClientError) as exc:
            latency = (time.perf_counter() - t0) * 1000.0
            self._emit(
                step_id=step_id,
                tool="initialize",
                latency_ms=latency,
                status="halted",
                error_code=exc.error_code,
            )
            raise

    def execute_step(self, step: StepSpec) -> ToolCallResult:
        t0 = time.perf_counter()
        try:
            base, resolved, validated_args = validate_tool_call(
                step.tool,
                step.arguments,
                registry=self.registry,
                step_id=step.step_id,
            )

            if base == "android_scroll_to_node":
                enforce_scroll_limit(self._scroll_total + 1, MAX_SCROLLS, step_id=step.step_id)

            if is_sensitive_action(base, validated_args, step.target_metadata):
                node_ref = str(
                    validated_args.get("node_id")
                    or validated_args.get("value")
                    or "unknown-node"
                )
                draft_hash = compute_draft_hash({"tool": base, "arguments": validated_args})
                key = step.action_key or f"{step.step_id}:{node_ref}"
                self.ledger.reserve_sensitive_action(
                    action_key=key,
                    step_id=step.step_id,
                    node_id=node_ref,
                    draft_hash=draft_hash,
                    approval_hash=step.approval_hash,
                    max_attempts=1,
                )

            result = self.client.call_tool(resolved, validated_args)

            if base == "android_get_screen_state":
                inspect_screen_state(
                    result.data if result.data is not None else result.text,
                    step_id=step.step_id,
                )
            elif base in {"android_wait_for_node", "android_scroll_to_node"}:
                scrolls_used = assert_node_found(
                    base, result.text, result.data, result.is_error, step_id=step.step_id
                )
                if base == "android_scroll_to_node":
                    self._scroll_total += max(1, scrolls_used)
                    enforce_scroll_limit(self._scroll_total, MAX_SCROLLS, step_id=step.step_id)
                inspect_screen_state(
                    result.data if result.data is not None else result.text,
                    step_id=step.step_id,
                )
            elif result.is_error:
                raise PolicyViolation(
                    "TOOL_CALL_ERROR",
                    f"{base} returned error state",
                    step_id=step.step_id,
                )

            latency = (time.perf_counter() - t0) * 1000.0
            self._emit(step_id=step.step_id, tool=base, latency_ms=latency, status="ok")
            return result
        except (PolicyViolation, McpClientError) as exc:
            latency = (time.perf_counter() - t0) * 1000.0
            self._emit(
                step_id=step.step_id,
                tool=step.tool,
                latency_ms=latency,
                status="halted",
                error_code=exc.error_code,
            )
            raise

    def run_steps(self, steps: list[StepSpec]) -> RunResult:
        try:
            self.initialize_and_preflight()
            for step in steps:
                self.execute_step(step)
            summary = summarize_latencies(self.telemetry.records)
            return RunResult(
                run_id=self.run_id,
                status="ok",
                steps_executed=len(self.telemetry.records),
                error_code=None,
                server_version=self.client.server_version,
                target_kind=self.client.target_kind,
                trace_path=str(self.telemetry.path),
                summary=summary,
            )
        except (PolicyViolation, McpClientError) as exc:
            summary = summarize_latencies(self.telemetry.records)
            return RunResult(
                run_id=self.run_id,
                status="halted",
                steps_executed=len(self.telemetry.records),
                error_code=exc.error_code,
                server_version=self.client.server_version,
                target_kind=self.client.target_kind,
                trace_path=str(self.telemetry.path),
                summary=summary,
                error_detail=self.client.redactor.redact_text(str(exc)),
            )

    def run_smoke_settings(self) -> RunResult:
        try:
            self.initialize_and_preflight()
            for step in settings_smoke_steps():
                res = self.execute_step(step)
                if step.step_id == "step-4-screen-top" and detect_settings_subpage(res.text):
                    msg = (
                        "Settings opened on a non-root subpage (fewer than 2 root anchors found); "
                        "navigate to Settings root before retrying"
                    )
                    self._emit(
                        step_id="step-5-scroll-battery",
                        tool="android_scroll_to_node",
                        latency_ms=0.0,
                        status="halted",
                        error_code="MISSING_NODE",
                    )
                    raise PolicyViolation(
                        "MISSING_NODE",
                        msg,
                        step_id="step-5-scroll-battery",
                        details={"recovery_hint": "settings_subpage_detected"},
                    )
            summary = summarize_latencies(self.telemetry.records)
            if summary["total_llm_tokens"] != 0:
                raise PolicyViolation(
                    "LLM_BOUNDARY_VIOLATION",
                    "Read-only smoke run must emit llm_tokens=0",
                )
            return RunResult(
                run_id=self.run_id,
                status="ok",
                steps_executed=len(self.telemetry.records),
                error_code=None,
                server_version=self.client.server_version,
                target_kind=self.client.target_kind,
                trace_path=str(self.telemetry.path),
                summary=summary,
            )
        except (PolicyViolation, McpClientError) as exc:
            summary = summarize_latencies(self.telemetry.records)
            return RunResult(
                run_id=self.run_id,
                status="halted",
                steps_executed=len(self.telemetry.records),
                error_code=exc.error_code,
                server_version=self.client.server_version,
                target_kind=self.client.target_kind,
                trace_path=str(self.telemetry.path),
                summary=summary,
                error_detail=self.client.redactor.redact_text(str(exc)),
            )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Deterministic ARC MCP orchestrator (Approach A)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--mock", action="store_true", help="Run 6-step read-only Settings smoke flow offline")
    mode.add_argument("--live", action="store_true", help="Run against ARC_MCP_URL + ARC_MCP_BEARER_TOKEN")
    parser.add_argument("--trace-path", type=str, default=None, help="JSONL telemetry output path")
    parser.add_argument("--ledger-path", type=str, default=None, help="Persistent HITL attempt ledger path")
    parser.add_argument("--prefix", type=str, default="", help="Optional mock device tool prefix")
    parser.add_argument(
        "--allow-shell-discovery",
        action="store_true",
        help="Disable strict preflight failure when server exposes android_shell_* (not recommended)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    tmp_dir = Path(tempfile.gettempdir())
    trace_path = Path(args.trace_path) if args.trace_path else tmp_dir / "arc_orchestrator_smoke.jsonl"
    ledger_path = Path(args.ledger_path) if args.ledger_path else tmp_dir / "arc_orchestrator_ledger.json"

    if args.mock:
        mock_token = "mock-offline-token-0000"
        redactor = SecretRedactor(extra_secrets=(mock_token,))
        client = ArcMcpClient(
            url="http://127.0.0.1:8080/mcp",
            bearer_token=mock_token,
            transport=build_mock_settings_transport(prefix=args.prefix),
            redactor=redactor,
        )
    else:
        try:
            client = ArcMcpClient.from_env()
        except McpClientError as exc:
            print(json.dumps({"status": "halted", "error_code": exc.error_code, "message": str(exc)}))
            return 1
        redactor = client.redactor

    try:
        writer = TelemetryWriter(trace_path, redactor=redactor)
        ledger = AttemptLedger(ledger_path)
        runner = DeterministicRunner(
            client=client,
            telemetry=writer,
            ledger=ledger,
            strict_tool_check=not args.allow_shell_discovery,
        )
        result = runner.run_smoke_settings()
    finally:
        client.close()
    output = {
        "run_id": result.run_id,
        "status": result.status,
        "error_code": result.error_code,
        "steps_executed": result.steps_executed,
        "server_version": result.server_version,
        "target_kind": result.target_kind,
        "trace_path": result.trace_path,
        "summary": result.summary,
    }
    if result.status == "halted":
        output["error_detail"] = result.error_detail
    print(json.dumps(redactor.redact_obj(output), separators=(",", ":")))
    return 0 if result.status == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
