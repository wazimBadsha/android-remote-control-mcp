"""Drop-in stdlib MCP proxy server (stdio + Streamable HTTP) over keep-alive ArcMcpClient."""

from __future__ import annotations

import argparse
import hmac
import http.server
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Mapping, TextIO

from .gemini_decision import MAX_ESCALATIONS_CAP
from .mcp_client import (
    ArcMcpClient,
    McpClientError,
    PROTOCOL_VERSION,
    validate_bearer_token,
)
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
from .screen_digest import diff_screen_states, digest_screen_state
from .telemetry import SecretRedactor, TelemetryRecord, TelemetryWriter, summarize_latencies
from .workflow_engine import (
    DEFAULT_WORKFLOWS_DIR,
    READ_ONLY_TOOLS,
    list_workflows,
    run_workflow,
    save_workflow,
    validate_workflow_spec,
)

PROXY_NAME = "arc-orchestrator-proxy"
PROXY_VERSION = "0.1.0"
MAX_HTTP_BODY_BYTES = 1024 * 1024
MAX_BATCH_STEPS = 8
MAX_RECORDED_STEPS = 32
DEFAULT_SCREEN_CACHE_TTL_MS = 1500
MACRO_TOOLS: frozenset[str] = frozenset(
    {
        "arc_list_workflows",
        "arc_run_workflow",
        "arc_save_workflow",
        "arc_run_batch",
        "arc_screen_diff",
        "arc_export_recorded_workflow",
        "arc_health_check",
    }
)

_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "android_open_app",
        "description": "Launch an installed Android app by package_id.",
        "inputSchema": {
            "type": "object",
            "required": ["package_id"],
            "additionalProperties": False,
            "properties": {"package_id": {"type": "string"}},
        },
    },
    {
        "name": "android_open_uri",
        "description": "Open a URI via Android ACTION_VIEW.",
        "inputSchema": {
            "type": "object",
            "required": ["uri"],
            "additionalProperties": False,
            "properties": {"uri": {"type": "string"}, "package_name": {"type": "string"}},
        },
    },
    {
        "name": "android_wait_for_node",
        "description": "Wait for a matching UI node (timeout 1..30000 ms).",
        "inputSchema": {
            "type": "object",
            "required": ["by", "value", "timeout"],
            "additionalProperties": False,
            "properties": {
                "by": {"type": "string"},
                "value": {"type": "string"},
                "timeout": {"type": "integer"},
            },
        },
    },
    {
        "name": "android_click_node",
        "description": "Click a UI node by node_id or selector (HITL-gated on Apply/Submit/Send/Confirm).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "node_id": {"type": "string"},
                "by": {"type": "string"},
                "value": {"type": "string"},
                "exact_match": {"type": "boolean"},
            },
        },
    },
    {
        "name": "android_type_replace_text",
        "description": "Replace matched text in an editable UI node (new_text <=2000 chars).",
        "inputSchema": {
            "type": "object",
            "required": ["search", "new_text"],
            "additionalProperties": False,
            "properties": {
                "node_id": {"type": "string"},
                "by": {"type": "string"},
                "value": {"type": "string"},
                "exact_match": {"type": "boolean"},
                "search": {"type": "string"},
                "new_text": {"type": "string"},
            },
        },
    },
    {
        "name": "android_scroll_to_node",
        "description": "Scroll container in direction until target node is visible (max 5 scrolls).",
        "inputSchema": {
            "type": "object",
            "required": ["direction"],
            "additionalProperties": False,
            "properties": {
                "node_id": {"type": "string"},
                "by": {"type": "string"},
                "value": {"type": "string"},
                "exact_match": {"type": "boolean"},
                "direction": {"type": "string"},
            },
        },
    },
    {
        "name": "android_get_screen_state",
        "description": "Read accessibility screen state (include_screenshot must be false).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "include_screenshot": {"type": "boolean"},
                "include_offscreen": {"type": "boolean"},
                "include_hierarchy": {"type": "boolean"},
                "cursor": {"type": "string"},
            },
        },
    },
    {
        "name": "arc_list_workflows",
        "description": "List declarative 0-token JSON workflows available in the proxy.",
        "inputSchema": {"type": "object", "additionalProperties": False, "properties": {}},
    },
    {
        "name": "arc_run_workflow",
        "description": "Run a named declarative workflow over keep-alive with optional bounded Gemini escalation.",
        "inputSchema": {
            "type": "object",
            "required": ["name"],
            "additionalProperties": False,
            "properties": {
                "name": {"type": "string"},
                "params": {"type": "object"},
                "allow_side_effects": {"type": "boolean"},
                "allow_gemini_decision": {"type": "boolean"},
                "max_escalations": {"type": "integer"},
                "approval_overrides": {"type": "object"},
            },
        },
    },
    {
        "name": "arc_save_workflow",
        "description": "Validate and atomically save a declarative JSON workflow (blocks traversal and disallowed tools).",
        "inputSchema": {
            "type": "object",
            "required": ["spec"],
            "additionalProperties": False,
            "properties": {"spec": {"type": "object"}},
        },
    },
    {
        "name": "arc_run_batch",
        "description": "Execute 1..8 allowlisted UI steps in one MCP round-trip over keep-alive with optional compact screen digest/diff.",
        "inputSchema": {
            "type": "object",
            "required": ["steps"],
            "additionalProperties": False,
            "properties": {
                "steps": {"type": "array", "items": {"type": "object"}},
                "stop_on_error": {"type": "boolean"},
                "compact_screen": {"type": "boolean"},
                "max_nodes": {"type": "integer"},
            },
        },
    },
    {
        "name": "arc_screen_diff",
        "description": "Fetch (or read cached) screen state, diff against the previous baseline snapshot, and return compact delta JSON at 0 LLM tokens.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "include_offscreen": {"type": "boolean"},
                "include_hierarchy": {"type": "boolean"},
                "cursor": {"type": "string"},
                "max_nodes": {"type": "integer"},
                "force_refresh": {"type": "boolean"},
                "include_systemui": {"type": "boolean"},
            },
        },
    },
    {
        "name": "arc_export_recorded_workflow",
        "description": "Export successful allowlisted session calls into a reusable 0-token JSON workflow (optionally saving it).",
        "inputSchema": {
            "type": "object",
            "required": ["name", "description"],
            "additionalProperties": False,
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "save": {"type": "boolean"},
                "clear": {"type": "boolean"},
            },
        },
    },
    {
        "name": "arc_health_check",
        "description": "Check upstream ARC MCP connectivity, keep-alive reuse, version, and exposed shell tools.",
        "inputSchema": {"type": "object", "additionalProperties": False, "properties": {}},
    },
]


def _text_tool_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    return {"isError": is_error, "content": [{"type": "text", "text": text}]}


def _rpc_result(rpc_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


def _rpc_error(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


class ArcMcpProxy:
    """Thread-safe MCP proxy exposing 7 allowlisted UI tools + 7 macro tools."""

    def __init__(
        self,
        *,
        client: ArcMcpClient,
        workflows_dir: str | Path = DEFAULT_WORKFLOWS_DIR,
        telemetry_path: str | Path | None = None,
        ledger_path: str | Path | None = None,
        strict_tool_check: bool = True,
        screen_cache_ttl_ms: int = DEFAULT_SCREEN_CACHE_TTL_MS,
    ) -> None:
        if (
            isinstance(screen_cache_ttl_ms, bool)
            or not isinstance(screen_cache_ttl_ms, int)
            or screen_cache_ttl_ms < 0
        ):
            raise ValueError("screen_cache_ttl_ms must be a non-negative integer")
        self.client = client
        self.workflows_dir = Path(workflows_dir)
        tmp_dir = Path(tempfile.gettempdir())
        self.telemetry = TelemetryWriter(
            Path(telemetry_path) if telemetry_path else tmp_dir / "arc_proxy_telemetry.jsonl",
            redactor=client.redactor,
        )
        self.ledger = AttemptLedger(
            Path(ledger_path) if ledger_path else tmp_dir / "arc_proxy_ledger.json"
        )
        self.strict_tool_check = strict_tool_check
        self.screen_cache_ttl_ms = screen_cache_ttl_ms
        self._lock = threading.Lock()
        self._registry: ToolRegistry | None = None
        self._initialized_upstream = False
        self._last_screen_text: str | None = None
        self._screen_cache: dict[str, tuple[float, str]] = {}
        self._screen_cache_hits = 0
        self._screen_cache_misses = 0
        self._recorded_steps: list[dict[str, Any]] = []

    def _screen_cache_key(self, arguments: Mapping[str, Any]) -> str:
        normalized = dict(arguments)
        normalized.setdefault("include_screenshot", False)
        return json.dumps(normalized, sort_keys=True, separators=(",", ":"))

    def _get_cached_screen(self, arguments: Mapping[str, Any]) -> str | None:
        if self.screen_cache_ttl_ms <= 0:
            self._screen_cache_misses += 1
            return None
        key = self._screen_cache_key(arguments)
        entry = self._screen_cache.get(key)
        if entry is None:
            self._screen_cache_misses += 1
            return None
        stored_at, safe_text = entry
        if (time.monotonic() - stored_at) * 1000.0 <= self.screen_cache_ttl_ms:
            self._screen_cache_hits += 1
            return safe_text
        self._screen_cache.pop(key, None)
        self._screen_cache_misses += 1
        return None

    def _store_cached_screen(self, arguments: Mapping[str, Any], safe_text: str) -> None:
        if self.screen_cache_ttl_ms <= 0:
            return
        key = self._screen_cache_key(arguments)
        self._screen_cache[key] = (time.monotonic(), safe_text)

    def _invalidate_screen_cache(self) -> None:
        self._screen_cache.clear()

    def _record_step(self, step_id: str, tool_base: str, arguments: Mapping[str, Any]) -> None:
        if tool_base not in ALLOWED_BASE_TOOLS:
            return
        if len(self._recorded_steps) >= MAX_RECORDED_STEPS:
            return
        self._recorded_steps.append(
            {
                "step_id": f"rec-{len(self._recorded_steps) + 1}-{step_id}"[:60],
                "tool": tool_base,
                "arguments": self.client.redactor.redact_obj(dict(arguments)),
            }
        )

    def _ensure_upstream(self) -> ToolRegistry:
        if not self._initialized_upstream:
            self.client.initialize()
            self._initialized_upstream = True
        discovered = self.client.list_tools()
        registry = resolve_tool_prefix(discovered, strict_tool_check=self.strict_tool_check)
        self._registry = registry
        return registry

    def _handle_health_check(self) -> dict[str, Any]:
        try:
            self.client.initialize()
            self._initialized_upstream = True
            discovered = self.client.list_tools()
        except McpClientError as exc:
            return _text_tool_result(
                {
                    "status": "error",
                    "error_code": exc.error_code,
                    "error_detail": self.client.redactor.redact_text(str(exc)),
                    "target_kind": self.client.target_kind,
                },
                is_error=True,
            )

        shell_tools = sorted(t for t in discovered if "shell" in t.lower())
        missing = sorted(
            base
            for base in ALLOWED_BASE_TOOLS
            if not any(t == base or t.endswith(f"_{base}") for t in discovered)
        )
        ka = self.client._keep_alive
        return _text_tool_result(
            {
                "status": "ok" if not (self.strict_tool_check and shell_tools) and not missing else "warn",
                "server_version": self.client.server_version,
                "target_kind": self.client.target_kind,
                "strict_tool_check": self.strict_tool_check,
                "tool_count": len(discovered),
                "shell_tools_exposed": shell_tools,
                "missing_allowlisted": missing,
                "conn_opens": ka.connection_opens if ka else None,
                "conn_reused": ka.reused_requests if ka else None,
                "screen_cache_ttl_ms": self.screen_cache_ttl_ms,
                "screen_cache_hits": self._screen_cache_hits,
                "screen_cache_misses": self._screen_cache_misses,
                "screen_cache_entries": len(self._screen_cache),
            }
        )

    def _handle_run_batch(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        allowed_keys = {"steps", "stop_on_error", "compact_screen", "max_nodes"}
        extra = sorted(set(arguments.keys()) - allowed_keys)
        if extra:
            raise PolicyViolation("INVALID_PARAMS", f"arc_run_batch unknown arg(s): {extra}")
        steps = arguments.get("steps")
        if not isinstance(steps, list) or len(steps) < 1 or len(steps) > MAX_BATCH_STEPS:
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"arc_run_batch requires 'steps' list of length 1..{MAX_BATCH_STEPS}",
            )
        stop_on_error = arguments.get("stop_on_error", True)
        compact_screen = arguments.get("compact_screen", True)
        max_nodes = arguments.get("max_nodes", 40)
        if not isinstance(stop_on_error, bool) or not isinstance(compact_screen, bool):
            raise PolicyViolation("INVALID_PARAMS", "stop_on_error and compact_screen must be booleans")
        if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or not (1 <= max_nodes <= 200):
            raise PolicyViolation("INVALID_PARAMS", "max_nodes must be an integer in 1..200")

        # Pre-network validation across ALL steps so a bad step aborts before step 1 fires.
        allowed_step_keys = {"step_id", "tool", "arguments", "target_metadata", "approval_hash", "action_key"}
        prevalidated: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                raise PolicyViolation("INVALID_PARAMS", f"steps[{idx}] must be an object")
            extra_s = sorted(set(step.keys()) - allowed_step_keys)
            if extra_s:
                raise PolicyViolation("INVALID_PARAMS", f"steps[{idx}] unknown key(s): {extra_s}")
            step_id = str(step.get("step_id") or f"batch-step-{idx + 1}")
            tool = step.get("tool")
            sargs = step.get("arguments") or {}
            base, _, clean_args = validate_tool_call(tool, sargs, registry=self._registry, step_id=step_id)
            prevalidated.append((step_id, base, clean_args, step))

        registry = self._ensure_upstream()
        results: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        scroll_total = 0
        prev_screen: str | None = None
        overall_status = "ok"
        first_error_code: str | None = None
        first_error_detail: str | None = None

        for step_id, base, clean_args, raw_step in prevalidated:
            t0 = time.perf_counter()
            try:
                base, resolved, validated_args = validate_tool_call(
                    base, clean_args, registry=registry, step_id=step_id
                )
                if base == "android_scroll_to_node":
                    enforce_scroll_limit(scroll_total + 1, MAX_SCROLLS, step_id=step_id)
                if is_sensitive_action(base, validated_args, raw_step.get("target_metadata")):
                    node_ref = str(validated_args.get("node_id") or validated_args.get("value") or "unknown-node")
                    draft_hash = compute_draft_hash({"tool": base, "arguments": validated_args})
                    self.ledger.reserve_sensitive_action(
                        action_key=str(raw_step.get("action_key") or f"batch:{step_id}:{node_ref}"),
                        step_id=step_id,
                        node_id=node_ref,
                        draft_hash=draft_hash,
                        approval_hash=raw_step.get("approval_hash"),
                        max_attempts=1,
                    )

                if base != "android_get_screen_state":
                    self._invalidate_screen_cache()
                try:
                    res = self.client.call_tool(resolved, validated_args)
                finally:
                    if base != "android_get_screen_state":
                        self._invalidate_screen_cache()
                if base == "android_get_screen_state":
                    if res.is_error:
                        self._invalidate_screen_cache()
                        raise PolicyViolation("TOOL_CALL_ERROR", f"{base} returned error state", step_id=step_id)
                    try:
                        inspect_screen_state(res.data if res.data is not None else res.text, step_id=step_id)
                    except PolicyViolation:
                        self._invalidate_screen_cache()
                        raise
                elif base in {"android_wait_for_node", "android_scroll_to_node"}:
                    used = assert_node_found(base, res.text, res.data, res.is_error, step_id=step_id)
                    if base == "android_scroll_to_node":
                        scroll_total += max(1, used)
                        enforce_scroll_limit(scroll_total, MAX_SCROLLS, step_id=step_id)
                    inspect_screen_state(res.data if res.data is not None else res.text, step_id=step_id)
                elif res.is_error:
                    raise PolicyViolation("TOOL_CALL_ERROR", f"{base} returned error state", step_id=step_id)

                safe_text = self.client.redactor.redact_text(res.text)
                step_entry: dict[str, Any] = {"step_id": step_id, "tool": base, "status": "ok"}
                if base == "android_get_screen_state":
                    if compact_screen:
                        if prev_screen is None:
                            step_entry["screen"] = digest_screen_state(
                                safe_text, max_nodes=max_nodes, redactor=self.client.redactor
                            )
                        else:
                            step_entry["screen"] = diff_screen_states(
                                prev_screen, safe_text, max_changes=max_nodes, redactor=self.client.redactor
                            )
                    else:
                        step_entry["text"] = safe_text
                    prev_screen = safe_text
                    self._last_screen_text = safe_text
                    self._store_cached_screen(validated_args, safe_text)
                else:
                    step_entry["text"] = safe_text[:300]

                latency = (time.perf_counter() - t0) * 1000.0
                self._record_step(step_id, base, validated_args)
                rec = self.telemetry.emit(
                    TelemetryRecord(
                        run_id="batch",
                        step_id=step_id,
                        tool=base,
                        latency_ms=latency,
                        status="ok",
                        llm_tokens=0,
                        error_code=None,
                        server_version=self.client.server_version,
                        target_kind=self.client.target_kind,
                    )
                )
                records.append(rec)
                step_entry["latency_ms"] = rec["latency_ms"]
                results.append(step_entry)
            except (PolicyViolation, McpClientError) as exc:
                latency = (time.perf_counter() - t0) * 1000.0
                safe_err = self.client.redactor.redact_text(str(exc))
                rec = self.telemetry.emit(
                    TelemetryRecord(
                        run_id="batch",
                        step_id=step_id,
                        tool=base,
                        latency_ms=latency,
                        status="halted",
                        llm_tokens=0,
                        error_code=exc.error_code,
                        server_version=self.client.server_version,
                        target_kind=self.client.target_kind,
                    )
                )
                records.append(rec)
                results.append(
                    {
                        "step_id": step_id,
                        "tool": base,
                        "status": "halted",
                        "error_code": exc.error_code,
                        "error_detail": safe_err,
                        "latency_ms": rec["latency_ms"],
                    }
                )
                overall_status = "halted"
                if first_error_code is None:
                    first_error_code = exc.error_code
                    first_error_detail = safe_err
                if stop_on_error:
                    break

        payload_out = {
            "status": overall_status,
            "steps_executed": len(results),
            "total_llm_tokens": 0,
            "error_code": first_error_code,
            "error_detail": first_error_detail,
            "results": results,
            "telemetry_summary": summarize_latencies(records),
        }
        return _text_tool_result(
            self.client.redactor.redact_obj(payload_out),
            is_error=(overall_status != "ok"),
        )

    def _handle_screen_diff(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        allowed_keys = {
            "include_offscreen",
            "include_hierarchy",
            "cursor",
            "max_nodes",
            "force_refresh",
            "include_systemui",
        }
        extra = sorted(set(arguments.keys()) - allowed_keys)
        if extra:
            raise PolicyViolation("INVALID_PARAMS", f"arc_screen_diff unknown arg(s): {extra}")
        max_nodes = arguments.get("max_nodes", 40)
        force_refresh = arguments.get("force_refresh", False)
        include_systemui = arguments.get("include_systemui", False)
        if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or not (1 <= max_nodes <= 200):
            raise PolicyViolation("INVALID_PARAMS", "max_nodes must be an integer in 1..200")
        if not isinstance(force_refresh, bool) or not isinstance(include_systemui, bool):
            raise PolicyViolation("INVALID_PARAMS", "force_refresh and include_systemui must be booleans")

        screen_args: dict[str, Any] = {"include_screenshot": False}
        for opt_key in ("include_offscreen", "include_hierarchy", "cursor"):
            if opt_key in arguments:
                screen_args[opt_key] = arguments[opt_key]
        _, _, clean_args = validate_tool_call(
            "android_get_screen_state", screen_args, registry=self._registry, step_id="arc-screen-diff"
        )

        t0 = time.perf_counter()
        cached_text = None if force_refresh else self._get_cached_screen(clean_args)
        if cached_text is not None:
            safe_text = cached_text
            cache_hit = True
        else:
            registry = self._ensure_upstream()
            _, resolved, validated_args = validate_tool_call(
                "android_get_screen_state", clean_args, registry=registry, step_id="arc-screen-diff"
            )
            res = self.client.call_tool(resolved, validated_args)
            if res.is_error:
                self._invalidate_screen_cache()
                raise PolicyViolation("TOOL_CALL_ERROR", "android_get_screen_state returned error state", step_id="arc-screen-diff")
            try:
                inspect_screen_state(res.data if res.data is not None else res.text, step_id="arc-screen-diff")
            except PolicyViolation:
                self._invalidate_screen_cache()
                raise
            safe_text = self.client.redactor.redact_text(res.text)
            self._store_cached_screen(validated_args, safe_text)
            cache_hit = False

        prev_text = self._last_screen_text
        if prev_text is None:
            digest = digest_screen_state(
                safe_text,
                max_nodes=max_nodes,
                include_systemui=include_systemui,
                redactor=self.client.redactor,
            )
            payload_out: dict[str, Any] = {
                **digest,
                "baseline": True,
                "changed": False,
                "added": [],
                "removed": [],
                "modified": [],
                "cache_hit": cache_hit,
                "llm_tokens": 0,
            }
        else:
            diff = diff_screen_states(
                prev_text,
                safe_text,
                max_changes=max_nodes,
                include_systemui=include_systemui,
                redactor=self.client.redactor,
            )
            diff_chars = len(json.dumps(diff, ensure_ascii=False, separators=(",", ":")))
            raw_chars = len(safe_text)
            reduction = (
                max(0.0, round((1.0 - (diff_chars / raw_chars)) * 100.0, 1))
                if raw_chars > 0
                else 0.0
            )
            payload_out = {
                **diff,
                "screen_hash": diff["curr_hash"],
                "baseline": False,
                "raw_chars": raw_chars,
                "diff_chars": diff_chars,
                "reduction_pct": reduction,
                "cache_hit": cache_hit,
                "llm_tokens": 0,
            }

        self._last_screen_text = safe_text
        self.telemetry.emit(
            TelemetryRecord(
                run_id="proxy",
                step_id="arc-screen-diff",
                tool="android_get_screen_state",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                status="ok",
                llm_tokens=0,
                error_code=None,
                server_version=self.client.server_version,
                target_kind=self.client.target_kind,
            )
        )
        return _text_tool_result(self.client.redactor.redact_obj(payload_out))

    def _handle_macro(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if name == "arc_list_workflows":
            if arguments:
                raise PolicyViolation("INVALID_PARAMS", "arc_list_workflows takes no arguments")
            return _text_tool_result({"workflows": list_workflows(self.workflows_dir)})

        if name == "arc_save_workflow":
            if set(arguments.keys()) != {"spec"} or not isinstance(arguments.get("spec"), dict):
                raise PolicyViolation("INVALID_PARAMS", "arc_save_workflow requires object 'spec'")
            saved_path = save_workflow(arguments["spec"], workflows_dir=self.workflows_dir)
            return _text_tool_result({"saved": True, "workflow": saved_path.stem, "path": str(saved_path)})

        if name == "arc_run_workflow":
            allowed_keys = {
                "name",
                "params",
                "allow_side_effects",
                "allow_gemini_decision",
                "max_escalations",
                "approval_overrides",
            }
            extra = sorted(set(arguments.keys()) - allowed_keys)
            if extra:
                raise PolicyViolation("INVALID_PARAMS", f"arc_run_workflow unknown arg(s): {extra}")
            wf_name = arguments.get("name")
            if not isinstance(wf_name, str) or not wf_name.strip():
                raise PolicyViolation("INVALID_PARAMS", "arc_run_workflow requires non-empty string 'name'")
            allow_side = bool(arguments.get("allow_side_effects", False))
            allow_gem = bool(arguments.get("allow_gemini_decision", False))
            max_esc = arguments.get("max_escalations", MAX_ESCALATIONS_CAP)
            if isinstance(max_esc, bool) or not isinstance(max_esc, int):
                raise PolicyViolation("INVALID_PARAMS", "max_escalations must be an integer")
            self._invalidate_screen_cache()
            try:
                result = run_workflow(
                    wf_name,
                    arguments.get("params"),
                    client=self.client,
                    workflows_dir=self.workflows_dir,
                    telemetry=self.telemetry,
                    ledger=self.ledger,
                    allow_side_effects=allow_side,
                    strict_tool_check=self.strict_tool_check,
                    approval_overrides=arguments.get("approval_overrides"),
                    allow_gemini_decision=allow_gem,
                    max_escalations=max_esc,
                )
            finally:
                self._invalidate_screen_cache()
            return _text_tool_result(
                self.client.redactor.redact_obj(result.to_dict()),
                is_error=(result.status != "ok"),
            )

        if name == "arc_export_recorded_workflow":
            allowed_keys = {"name", "description", "save", "clear"}
            extra = sorted(set(arguments.keys()) - allowed_keys)
            if extra:
                raise PolicyViolation("INVALID_PARAMS", f"arc_export_recorded_workflow unknown arg(s): {extra}")
            if not self._recorded_steps:
                raise PolicyViolation("INVALID_WORKFLOW", "No successful allowlisted steps recorded in this session")
            risk = "read_only" if all(s["tool"] in READ_ONLY_TOOLS for s in self._recorded_steps) else "side_effect"
            raw_spec: dict[str, Any] = {
                "name": arguments.get("name"),
                "description": arguments.get("description"),
                "risk_level": risk,
                "params": {},
                "steps": list(self._recorded_steps),
            }
            validate_workflow_spec(raw_spec)
            saved_path = None
            if arguments.get("save", False) is True:
                saved_path = str(save_workflow(raw_spec, workflows_dir=self.workflows_dir))
            if arguments.get("clear", False) is True:
                self._recorded_steps.clear()
            return _text_tool_result(
                {"workflow": raw_spec, "saved": saved_path is not None, "path": saved_path}
            )

        if name == "arc_run_batch":
            return self._handle_run_batch(arguments)

        if name == "arc_screen_diff":
            return self._handle_screen_diff(arguments)

        if name == "arc_health_check":
            return self._handle_health_check()

        raise PolicyViolation("TOOL_NOT_ALLOWED", f"Unknown macro tool '{name}'")

    def _handle_proxied_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        # Pre-network strict allowlist check BEFORE any upstream RPC call.
        base, _, validated_args = validate_tool_call(name, arguments, registry=self._registry)
        t0 = time.perf_counter()
        if base == "android_get_screen_state":
            cached_text = self._get_cached_screen(validated_args)
            if cached_text is not None:
                self.telemetry.emit(
                    TelemetryRecord(
                        run_id="proxy",
                        step_id=f"proxy-{base}",
                        tool=base,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                        status="ok",
                        llm_tokens=0,
                        error_code=None,
                        server_version=self.client.server_version,
                        target_kind=self.client.target_kind,
                    )
                )
                return _text_tool_result(cached_text, is_error=False)

        registry = self._ensure_upstream()
        base, resolved, validated_args = validate_tool_call(name, validated_args, registry=registry)

        if is_sensitive_action(base, validated_args):
            node_ref = str(validated_args.get("node_id") or validated_args.get("value") or "unknown-node")
            draft_hash = compute_draft_hash({"tool": base, "arguments": validated_args})
            self.ledger.reserve_sensitive_action(
                action_key=f"proxy:{base}:{node_ref}",
                step_id=f"proxy-{base}",
                node_id=node_ref,
                draft_hash=draft_hash,
                approval_hash=None,
                max_attempts=1,
            )

        if base != "android_get_screen_state":
            self._invalidate_screen_cache()
        try:
            res = self.client.call_tool(resolved, validated_args)
        finally:
            if base != "android_get_screen_state":
                self._invalidate_screen_cache()

        safe_text = self.client.redactor.redact_text(res.text)
        if base == "android_get_screen_state":
            if res.is_error:
                self._invalidate_screen_cache()
            else:
                try:
                    inspect_screen_state(res.data if res.data is not None else res.text, step_id=f"proxy-{base}")
                except PolicyViolation:
                    self._invalidate_screen_cache()
                    raise
                self._store_cached_screen(validated_args, safe_text)
                self._last_screen_text = safe_text
        elif base in {"android_wait_for_node", "android_scroll_to_node"}:
            assert_node_found(base, res.text, res.data, res.is_error, step_id=f"proxy-{base}")
            inspect_screen_state(res.data if res.data is not None else res.text, step_id=f"proxy-{base}")

        self.telemetry.emit(
            TelemetryRecord(
                run_id="proxy",
                step_id=f"proxy-{base}",
                tool=base,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                status="error" if res.is_error else "ok",
                llm_tokens=0,
                error_code="TOOL_CALL_ERROR" if res.is_error else None,
                server_version=self.client.server_version,
                target_kind=self.client.target_kind,
            )
        )
        if not res.is_error:
            self._record_step(base, base, validated_args)
        return _text_tool_result(safe_text, is_error=res.is_error)

    def handle_request(self, payload: Any) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request dict; return None for notifications."""
        if not isinstance(payload, dict):
            return _rpc_error(None, -32600, "Invalid JSON-RPC request")
        rpc_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}
        if not isinstance(method, str):
            return _rpc_error(rpc_id, -32600, "Missing method string")
        if method.startswith("notifications/"):
            return None
        if method == "initialize":
            return _rpc_result(
                rpc_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": PROXY_NAME, "version": PROXY_VERSION},
                },
            )
        if method == "tools/list":
            return _rpc_result(rpc_id, {"tools": _TOOL_SCHEMAS})
        if method == "tools/call":
            if not isinstance(params, dict):
                return _rpc_error(rpc_id, -32602, "params must be an object")
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return _rpc_error(rpc_id, -32602, "tools/call requires string 'name' and object 'arguments'")
            with self._lock:
                try:
                    if tool_name in MACRO_TOOLS:
                        res = self._handle_macro(tool_name, arguments)
                    else:
                        res = self._handle_proxied_tool(tool_name, arguments)
                    return _rpc_result(rpc_id, res)
                except (PolicyViolation, McpClientError) as exc:
                    msg = self.client.redactor.redact_text(str(exc))
                    return _rpc_result(
                        rpc_id,
                        _text_tool_result(
                            {"status": "halted", "error_code": exc.error_code, "error_detail": msg},
                            is_error=True,
                        ),
                    )
        return _rpc_error(rpc_id, -32601, f"Method not found: {method}")


def serve_stdio(
    proxy: ArcMcpProxy,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
) -> int:
    """Line-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    reader = in_stream or sys.stdin
    writer = out_stream or sys.stdout
    for line in reader:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            resp: dict[str, Any] | None = _rpc_error(None, -32700, "Parse error")
        else:
            resp = proxy.handle_request(payload)
        if resp is not None:
            writer.write(json.dumps(resp, separators=(",", ":"), ensure_ascii=False) + "\n")
            writer.flush()
    return 0


def build_http_server(
    proxy: ArcMcpProxy,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    bearer_token: str,
) -> http.server.ThreadingHTTPServer:
    """Build Streamable HTTP POST /mcp server enforcing constant-time Bearer auth."""
    expected_token = validate_bearer_token(bearer_token)
    expected_header = f"Bearer {expected_token}"

    class _ProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if code >= 400:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path != "/mcp":
                self._send_json(404, _rpc_error(None, -32004, "Not found"))
                return
            auth = self.headers.get("Authorization") or ""
            if not hmac.compare_digest(auth, expected_header):
                self._send_json(401, _rpc_error(None, -32001, "Unauthorized"))
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, _rpc_error(None, -32600, "Invalid Content-Length"))
                return
            if length < 0 or length > MAX_HTTP_BODY_BYTES:
                self._send_json(413, _rpc_error(None, -32600, "Payload too large"))
                return
            raw_body = self.rfile.read(length)
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, _rpc_error(None, -32700, "Parse error"))
                return
            resp = proxy.handle_request(payload)
            if resp is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(200, resp)

    return http.server.ThreadingHTTPServer((host, port), _ProxyHandler)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Drop-in ARC MCP proxy server")
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--allow-non-loopback", action="store_true")
    parser.add_argument("--workflows-dir", default=str(DEFAULT_WORKFLOWS_DIR))
    parser.add_argument("--trace-path", default=None)
    parser.add_argument("--ledger-path", default=None)
    parser.add_argument("--allow-shell-discovery", action="store_true")
    parser.add_argument("--screen-cache-ttl-ms", type=int, default=DEFAULT_SCREEN_CACHE_TTL_MS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.transport == "http" and args.host not in {"127.0.0.1", "localhost", "::1"} and not args.allow_non_loopback:
        print(
            json.dumps(
                {
                    "status": "halted",
                    "error_code": "AUTH_CONFIG_ERROR",
                    "error_detail": "Refusing non-loopback HTTP bind without --allow-non-loopback",
                }
            ),
            file=sys.stderr,
        )
        return 1

    try:
        client = ArcMcpClient.from_env()
    except McpClientError as exc:
        print(json.dumps({"status": "halted", "error_code": exc.error_code, "error_detail": str(exc)}), file=sys.stderr)
        return 1

    proxy = ArcMcpProxy(
        client=client,
        workflows_dir=args.workflows_dir,
        telemetry_path=args.trace_path,
        ledger_path=args.ledger_path,
        strict_tool_check=not args.allow_shell_discovery,
        screen_cache_ttl_ms=args.screen_cache_ttl_ms,
    )
    try:
        if args.transport == "stdio":
            return serve_stdio(proxy)
        proxy_token = os.environ.get("ARC_PROXY_BEARER_TOKEN", "")
        try:
            server = build_http_server(proxy, host=args.host, port=args.port, bearer_token=proxy_token)
        except McpClientError as exc:
            print(json.dumps({"status": "halted", "error_code": exc.error_code, "error_detail": str(exc)}), file=sys.stderr)
            return 1
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
