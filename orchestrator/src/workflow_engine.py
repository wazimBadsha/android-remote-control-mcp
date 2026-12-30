"""Declarative 0-token JSON workflow engine for deterministic ARC MCP execution."""

from __future__ import annotations

import json
import os
import re
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .gemini_decision import (
    GeminiDecisionClient,
    GeminiDecisionError,
    MAX_ESCALATIONS_CAP,
)
from .local_decision import LocalFirstDecisionRouter, LocalOllamaDecisionClient
from .mcp_client import ArcMcpClient, McpClientError
from .policy import (
    ALLOWED_BASE_TOOLS,
    AttemptLedger,
    PolicyViolation,
    validate_tool_call,
)
from .runner import DeterministicRunner, StepSpec
from .telemetry import (
    SecretRedactor,
    TelemetryRecord,
    TelemetryWriter,
    summarize_latencies,
)

DEFAULT_WORKFLOWS_DIR = Path(__file__).resolve().parent.parent / "workflows"

RISK_LEVELS: frozenset[str] = frozenset({"read_only", "side_effect"})
READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "android_get_screen_state",
        "android_wait_for_node",
        "android_open_app",
        "android_scroll_to_node",
    }
)
PARAM_TYPES: frozenset[str] = frozenset({"string", "integer", "boolean"})
EXTRACT_MODES: frozenset[str] = frozenset({"notifications", "screen_summary"})
MAX_DECISION_ESCALATIONS = 2

_WORKFLOW_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PARAM_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")
_STEP_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_PLACEHOLDER_FULL_RE = re.compile(r"^\{\{([a-zA-Z_][a-zA-Z0-9_]*)\}\}$")
_PLACEHOLDER_ANY_RE = re.compile(r"\{\{([^}]+)\}\}")
_NOTIF_DESC_RE = re.compile(r"^\s*(.+?)\s+notification:\s*$", re.IGNORECASE)
_TOP_KEYS = frozenset(
    {"name", "description", "risk_level", "params", "steps", "decision_hook"}
)
_PARAM_SPEC_KEYS = frozenset({"type", "required", "default", "description"})
_STEP_KEYS = frozenset(
    {
        "step_id",
        "tool",
        "arguments",
        "fallback_selectors",
        "extract",
        "filter_param",
        "target_metadata",
        "approval_hash",
        "action_key",
    }
)
_SELECTOR_TOOLS: frozenset[str] = frozenset(
    {
        "android_wait_for_node",
        "android_click_node",
        "android_type_replace_text",
        "android_scroll_to_node",
    }
)
_FALLBACK_KEYS = frozenset({"by", "value", "exact_match"})
_DECISION_HOOK_KEYS = frozenset({"enabled", "purpose", "trigger_on", "max_escalations"})
_HOOK_TRIGGERS: frozenset[str] = frozenset(
    {"MISSING_NODE", "TRUNCATED_SCREEN", "UNEXPECTED_DIALOG", "TRIAGE"}
)
_UNSAFE_HOOK_RE = re.compile(
    r"(?i)(?:```|\bandroid_[a-z0-9_]+\b|\badb\s+shell\b|\bbash\s+-c\b|\bcmd(?:\.exe)?\s+/c\b)"
)


@dataclass(frozen=True)
class WorkflowParamSpec:
    """Typed parameter definition for a declarative workflow."""

    name: str
    param_type: str
    required: bool = False
    default: Any = None
    description: str = ""


@dataclass(frozen=True)
class DecisionHookSpec:
    """Metadata stub enabling bounded Gemini Decision API escalation (cmd-004)."""

    enabled: bool = False
    purpose: str = ""
    trigger_on: tuple[str, ...] = ()
    max_escalations: int = 0


@dataclass(frozen=True)
class WorkflowStepSpec:
    """Single validated step in a declarative workflow."""

    step_id: str
    tool: str
    arguments: dict[str, Any]
    extract: str | None = None
    filter_param: str | None = None
    target_metadata: dict[str, Any] | None = None
    approval_hash: str | None = None
    action_key: str | None = None
    fallback_selectors: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class WorkflowSpec:
    """Validated declarative workflow specification."""

    name: str
    description: str
    risk_level: str
    params: dict[str, WorkflowParamSpec]
    steps: tuple[WorkflowStepSpec, ...]
    decision_hook: DecisionHookSpec | None = None
    source_path: str | None = None


@dataclass(frozen=True)
class WorkflowRunResult:
    """Structured result of executing a declarative workflow."""

    workflow: str
    risk_level: str
    run_id: str
    status: str
    error_code: str | None
    error_detail: str | None
    steps_executed: int
    total_llm_tokens: int
    server_version: str
    target_kind: str
    step_outputs: list[dict[str, Any]] = field(default_factory=list)
    extracted: dict[str, Any] = field(default_factory=dict)
    telemetry_summary: dict[str, Any] = field(default_factory=dict)
    decision_hook: dict[str, Any] | None = None
    decisions: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow": self.workflow,
            "risk_level": self.risk_level,
            "run_id": self.run_id,
            "status": self.status,
            "error_code": self.error_code,
            "error_detail": self.error_detail,
            "steps_executed": self.steps_executed,
            "total_llm_tokens": self.total_llm_tokens,
            "server_version": self.server_version,
            "target_kind": self.target_kind,
            "step_outputs": self.step_outputs,
            "extracted": self.extracted,
            "telemetry_summary": self.telemetry_summary,
            "decision_hook": self.decision_hook,
            "decisions": self.decisions,
        }


def _check_param_type(value: Any, expected_type: str, label: str) -> None:
    if expected_type == "string":
        if not isinstance(value, str):
            raise PolicyViolation("INVALID_WORKFLOW", f"{label} must be a string")
    elif expected_type == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise PolicyViolation("INVALID_WORKFLOW", f"{label} must be an integer")
    elif expected_type == "boolean":
        if not isinstance(value, bool):
            raise PolicyViolation("INVALID_WORKFLOW", f"{label} must be a boolean")
    else:
        raise PolicyViolation("INVALID_WORKFLOW", f"Unsupported param type '{expected_type}'")


def _sanitize_workflow_name(name: Any) -> str:
    if not isinstance(name, str) or not _WORKFLOW_NAME_RE.match(name):
        raise PolicyViolation(
            "INVALID_WORKFLOW",
            "Workflow name must match ^[a-z0-9][a-z0-9_-]{0,63}$ (no paths or traversal)",
        )
    if ".." in name or "/" in name or "\\" in name:
        raise PolicyViolation("INVALID_WORKFLOW", "Workflow name contains forbidden path characters")
    return name


def _validate_decision_hook(raw: Any) -> DecisionHookSpec | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise PolicyViolation("INVALID_WORKFLOW", "'decision_hook' must be an object")
    extra = sorted(set(raw.keys()) - _DECISION_HOOK_KEYS)
    if extra:
        raise PolicyViolation("INVALID_WORKFLOW", f"Unknown decision_hook keys: {extra}")
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise PolicyViolation("INVALID_WORKFLOW", "decision_hook.enabled must be a boolean")
    purpose = raw.get("purpose", "")
    if not isinstance(purpose, str):
        raise PolicyViolation("INVALID_WORKFLOW", "decision_hook.purpose must be a string")
    if _UNSAFE_HOOK_RE.search(purpose):
        raise PolicyViolation(
            "INVALID_WORKFLOW",
            "decision_hook.purpose must not reference tools, shell commands, or code fences",
        )
    triggers_raw = raw.get("trigger_on", [])
    if not isinstance(triggers_raw, list) or not all(isinstance(t, str) for t in triggers_raw):
        raise PolicyViolation("INVALID_WORKFLOW", "decision_hook.trigger_on must be a list of strings")
    bad_triggers = sorted(set(triggers_raw) - _HOOK_TRIGGERS)
    if bad_triggers:
        raise PolicyViolation(
            "INVALID_WORKFLOW",
            f"Unsupported decision_hook trigger(s): {bad_triggers}",
        )
    max_esc = raw.get("max_escalations", 0)
    if isinstance(max_esc, bool) or not isinstance(max_esc, int) or not (0 <= max_esc <= MAX_DECISION_ESCALATIONS):
        raise PolicyViolation(
            "INVALID_WORKFLOW",
            f"decision_hook.max_escalations must be int in 0..{MAX_DECISION_ESCALATIONS}",
        )
    return DecisionHookSpec(
        enabled=enabled,
        purpose=purpose,
        trigger_on=tuple(triggers_raw),
        max_escalations=max_esc,
    )


def _sample_value_for_param(spec: WorkflowParamSpec, key: str) -> Any:
    if spec.default is not None:
        return spec.default
    if spec.param_type == "integer":
        return 5000 if key == "timeout" else 100
    if spec.param_type == "boolean":
        return False
    if key in {"package_id", "package_name"}:
        return "com.example.app"
    if key == "uri":
        return "https://example.invalid/item"
    if key == "direction":
        return "down"
    if key == "by":
        return "text"
    return "sample"


def _substitute_value(
    value: Any,
    params: Mapping[str, Any],
    param_specs: Mapping[str, WorkflowParamSpec],
) -> Any:
    if isinstance(value, str):
        full_match = _PLACEHOLDER_FULL_RE.match(value)
        if full_match:
            pname = full_match.group(1)
            if pname not in param_specs:
                raise PolicyViolation("UNKNOWN_PARAM", f"Undeclared placeholder '{{{{{pname}}}}}'")
            return params[pname]

        def _replace(match: re.Match[str]) -> str:
            pname = match.group(1).strip()
            if not _PARAM_NAME_RE.match(pname) or pname not in param_specs:
                raise PolicyViolation("UNKNOWN_PARAM", f"Undeclared placeholder '{{{{{pname}}}}}'")
            return str(params[pname])

        return _PLACEHOLDER_ANY_RE.sub(_replace, value)
    if isinstance(value, list):
        return [_substitute_value(item, params, param_specs) for item in value]
    if isinstance(value, dict):
        return {k: _substitute_value(v, params, param_specs) for k, v in value.items()}
    return value


def _check_template_refs(
    value: Any,
    param_specs: Mapping[str, WorkflowParamSpec],
) -> None:
    if isinstance(value, str):
        for match in _PLACEHOLDER_ANY_RE.finditer(value):
            pname = match.group(1).strip()
            if not _PARAM_NAME_RE.match(pname) or pname not in param_specs:
                raise PolicyViolation(
                    "UNKNOWN_PARAM",
                    f"Step references undeclared placeholder '{{{{{pname}}}}}'",
                )
    elif isinstance(value, list):
        for item in value:
            _check_template_refs(item, param_specs)
    elif isinstance(value, dict):
        for v in value.values():
            _check_template_refs(v, param_specs)


def validate_workflow_spec(
    raw: Mapping[str, Any],
    *,
    source_path: str | None = None,
) -> WorkflowSpec:
    """Validate declarative workflow schema, placeholder refs, and policy allowlist."""
    if not isinstance(raw, Mapping):
        raise PolicyViolation("INVALID_WORKFLOW", "Workflow root must be a JSON object")
    extra_top = sorted(set(raw.keys()) - _TOP_KEYS)
    if extra_top:
        raise PolicyViolation("INVALID_WORKFLOW", f"Disallowed top-level key(s): {extra_top}")

    name = _sanitize_workflow_name(raw.get("name"))
    description = raw.get("description")
    if not isinstance(description, str) or not description.strip():
        raise PolicyViolation("INVALID_WORKFLOW", "Workflow requires non-empty string 'description'")

    risk_level = raw.get("risk_level")
    if risk_level not in RISK_LEVELS:
        raise PolicyViolation(
            "INVALID_WORKFLOW",
            f"Workflow 'risk_level' must be one of {sorted(RISK_LEVELS)}",
        )

    params_raw = raw.get("params", {})
    if not isinstance(params_raw, dict):
        raise PolicyViolation("INVALID_WORKFLOW", "Workflow 'params' must be an object")
    params: dict[str, WorkflowParamSpec] = {}
    for pname, pdef in params_raw.items():
        if not isinstance(pname, str) or not _PARAM_NAME_RE.match(pname):
            raise PolicyViolation("INVALID_WORKFLOW", f"Invalid param name: '{pname}'")
        if not isinstance(pdef, dict):
            raise PolicyViolation("INVALID_WORKFLOW", f"Param '{pname}' spec must be an object")
        extra_p = sorted(set(pdef.keys()) - _PARAM_SPEC_KEYS)
        if extra_p:
            raise PolicyViolation("INVALID_WORKFLOW", f"Param '{pname}' has unknown key(s): {extra_p}")
        ptype = pdef.get("type")
        if ptype not in PARAM_TYPES:
            raise PolicyViolation(
                "INVALID_WORKFLOW",
                f"Param '{pname}' type must be one of {sorted(PARAM_TYPES)}",
            )
        required = pdef.get("required", False)
        if not isinstance(required, bool):
            raise PolicyViolation("INVALID_WORKFLOW", f"Param '{pname}' required must be a boolean")
        has_default = "default" in pdef
        default_val = pdef.get("default")
        if has_default and default_val is not None:
            _check_param_type(default_val, ptype, f"Param '{pname}' default")
        desc = pdef.get("description", "")
        if not isinstance(desc, str):
            raise PolicyViolation("INVALID_WORKFLOW", f"Param '{pname}' description must be a string")
        params[pname] = WorkflowParamSpec(
            name=pname,
            param_type=ptype,
            required=required,
            default=default_val,
            description=desc,
        )

    steps_raw = raw.get("steps")
    if not isinstance(steps_raw, list) or not steps_raw:
        raise PolicyViolation("INVALID_WORKFLOW", "Workflow requires non-empty 'steps' array")

    decision_hook = _validate_decision_hook(raw.get("decision_hook"))
    seen_ids: set[str] = set()
    validated_steps: list[WorkflowStepSpec] = []

    for idx, sdef in enumerate(steps_raw):
        if not isinstance(sdef, dict):
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}] must be an object")
        extra_s = sorted(set(sdef.keys()) - _STEP_KEYS)
        if extra_s:
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}] has unknown key(s): {extra_s}")
        step_id = sdef.get("step_id")
        if not isinstance(step_id, str) or not _STEP_ID_RE.match(step_id):
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}] has invalid step_id")
        if step_id in seen_ids:
            raise PolicyViolation("INVALID_WORKFLOW", f"Duplicate step_id '{step_id}'")
        seen_ids.add(step_id)

        tool = sdef.get("tool")
        if not isinstance(tool, str) or not tool.strip():
            raise PolicyViolation("TOOL_NOT_ALLOWED", f"steps[{idx}] requires string 'tool'", step_id=step_id)
        if tool not in ALLOWED_BASE_TOOLS:
            raise PolicyViolation(
                "TOOL_NOT_ALLOWED",
                f"Workflow step '{step_id}' uses disallowed tool '{tool}'",
                step_id=step_id,
            )
        if risk_level == "read_only" and tool not in READ_ONLY_TOOLS:
            raise PolicyViolation(
                "SIDE_EFFECT_NOT_ALLOWED",
                f"read_only workflow '{name}' cannot include mutating tool '{tool}'",
                step_id=step_id,
            )

        arguments = sdef.get("arguments")
        if not isinstance(arguments, dict):
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}].arguments must be an object")
        _check_template_refs(arguments, params)

        # Dry-validate step argument schema using sample values for declared placeholders.
        sample_params = {
            pname: _sample_value_for_param(pspec, pname) for pname, pspec in params.items()
        }
        sample_args = {
            k: _substitute_value(v, sample_params, params) for k, v in arguments.items()
        }
        validate_tool_call(tool, sample_args, step_id=step_id)

        extract = sdef.get("extract")
        if extract is not None and extract not in EXTRACT_MODES:
            raise PolicyViolation(
                "INVALID_WORKFLOW",
                f"steps[{idx}].extract must be one of {sorted(EXTRACT_MODES)}",
            )
        filter_param = sdef.get("filter_param")
        if filter_param is not None:
            if not isinstance(filter_param, str) or filter_param not in params:
                raise PolicyViolation(
                    "INVALID_WORKFLOW",
                    f"steps[{idx}].filter_param '{filter_param}' must reference a declared param",
                )
        target_meta = sdef.get("target_metadata")
        if target_meta is not None and not isinstance(target_meta, dict):
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}].target_metadata must be an object")
        approval_hash = sdef.get("approval_hash")
        if approval_hash is not None and not isinstance(approval_hash, str):
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}].approval_hash must be a string")
        action_key = sdef.get("action_key")
        if action_key is not None and not isinstance(action_key, str):
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}].action_key must be a string")

        fb_raw = sdef.get("fallback_selectors", [])
        if not isinstance(fb_raw, list) or len(fb_raw) > 5:
            raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}].fallback_selectors must be a list (<=5)")
        if fb_raw and tool not in _SELECTOR_TOOLS:
            raise PolicyViolation(
                "INVALID_WORKFLOW",
                f"steps[{idx}].fallback_selectors only supported on selector tools",
            )
        fallbacks: list[dict[str, Any]] = []
        for fb_idx, fb in enumerate(fb_raw):
            if not isinstance(fb, dict):
                raise PolicyViolation("INVALID_WORKFLOW", f"steps[{idx}].fallback_selectors[{fb_idx}] must be an object")
            extra_fb = sorted(set(fb.keys()) - _FALLBACK_KEYS)
            if extra_fb:
                raise PolicyViolation("INVALID_WORKFLOW", f"Unknown fallback_selector key(s): {extra_fb}")
            if "by" not in fb or "value" not in fb:
                raise PolicyViolation("INVALID_WORKFLOW", "fallback_selector requires 'by' and 'value'")
            _check_template_refs(fb, params)
            fallbacks.append(dict(fb))

        validated_steps.append(
            WorkflowStepSpec(
                step_id=step_id,
                tool=tool,
                arguments=dict(arguments),
                extract=extract,
                filter_param=filter_param,
                target_metadata=dict(target_meta) if target_meta is not None else None,
                approval_hash=approval_hash,
                action_key=action_key,
                fallback_selectors=tuple(fallbacks),
            )
        )

    return WorkflowSpec(
        name=name,
        description=description.strip(),
        risk_level=risk_level,
        params=params,
        steps=tuple(validated_steps),
        decision_hook=decision_hook,
        source_path=source_path,
    )


def _resolve_workflow_path(name: str, workflows_dir: Path) -> Path:
    safe_name = _sanitize_workflow_name(name)
    base = workflows_dir.resolve()
    target = (base / f"{safe_name}.json").resolve()
    if target.parent != base:
        raise PolicyViolation("INVALID_WORKFLOW", "Resolved workflow path escapes workflows directory")
    return target


def load_workflow(
    name: str,
    workflows_dir: str | Path = DEFAULT_WORKFLOWS_DIR,
) -> WorkflowSpec:
    """Load and strictly validate a declarative workflow JSON by name."""
    target = _resolve_workflow_path(name, Path(workflows_dir))
    if not target.exists():
        raise PolicyViolation("WORKFLOW_NOT_FOUND", f"Workflow '{name}' not found")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyViolation("INVALID_WORKFLOW", f"Failed to parse workflow '{name}': {type(exc).__name__}") from exc
    spec = validate_workflow_spec(raw, source_path=str(target))
    if spec.name != target.stem:
        raise PolicyViolation(
            "INVALID_WORKFLOW",
            f"Workflow name '{spec.name}' must match filename stem '{target.stem}'",
        )
    return spec


def list_workflows(workflows_dir: str | Path = DEFAULT_WORKFLOWS_DIR) -> list[dict[str, Any]]:
    """List validated workflows with compact metadata (0-token catalog)."""
    base = Path(workflows_dir)
    if not base.exists():
        return []
    catalog: list[dict[str, Any]] = []
    for path in sorted(base.glob("*.json")):
        spec = load_workflow(path.stem, workflows_dir=base)
        catalog.append(
            {
                "name": spec.name,
                "description": spec.description,
                "risk_level": spec.risk_level,
                "step_count": len(spec.steps),
                "params": {
                    pname: {
                        "type": p.param_type,
                        "required": p.required,
                        "default": p.default,
                    }
                    for pname, p in spec.params.items()
                },
                "decision_hook_enabled": bool(spec.decision_hook and spec.decision_hook.enabled),
            }
        )
    return catalog


def save_workflow(
    raw_spec: Mapping[str, Any],
    workflows_dir: str | Path = DEFAULT_WORKFLOWS_DIR,
) -> Path:
    """Validate and atomically save a workflow JSON, blocking path traversal & unsafe tools."""
    spec = validate_workflow_spec(raw_spec)
    base = Path(workflows_dir)
    target = _resolve_workflow_path(spec.name, base)
    base.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(dict(raw_spec), indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".wf-", suffix=".tmp", dir=str(base.resolve()))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def resolve_params(
    spec: WorkflowSpec,
    provided: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Bind defaults + caller params with strict unknown/missing/type checks."""
    supplied = dict(provided or {})
    unknown = sorted(set(supplied.keys()) - set(spec.params.keys()))
    if unknown:
        raise PolicyViolation("UNKNOWN_PARAM", f"Unknown parameter(s) for '{spec.name}': {unknown}")
    resolved: dict[str, Any] = {}
    for pname, pspec in spec.params.items():
        if pname in supplied:
            val = supplied[pname]
        elif pspec.default is not None:
            val = pspec.default
        elif pspec.required:
            raise PolicyViolation("MISSING_PARAM", f"Missing required parameter '{pname}' for '{spec.name}'")
        else:
            val = "" if pspec.param_type == "string" else (0 if pspec.param_type == "integer" else False)
        _check_param_type(val, pspec.param_type, f"Parameter '{pname}'")
        resolved[pname] = val
    return resolved


def extract_status_bar_notifications(
    screen_text: str,
    *,
    keyword: str = "",
) -> dict[str, Any]:
    """Extract active notification app labels from com.android.systemui status-bar nodes."""
    items: list[str] = []
    seen: set[str] = set()
    in_systemui = False
    for line in screen_text.splitlines():
        if line.startswith("--- window:"):
            in_systemui = "pkg:com.android.systemui" in line
            continue
        if not in_systemui:
            continue
        cols = line.split("\t")
        if len(cols) < 4:
            continue
        desc = cols[3]
        match = _NOTIF_DESC_RE.match(desc)
        if not match:
            continue
        app_label = match.group(1).strip()
        if keyword and keyword.lower() not in app_label.lower():
            continue
        if app_label not in seen:
            seen.add(app_label)
            items.append(app_label)
    return {
        "source": "com.android.systemui_status_bar",
        "filter": keyword,
        "count": len(items),
        "apps": items,
    }


def _extract_screen_summary(screen_text: str) -> dict[str, Any]:
    """Summarize focused window and node count without dumping personal screen text."""
    focused_pkg = "unknown"
    window_count = 0
    node_count = 0
    for line in screen_text.splitlines():
        if line.startswith("--- window:"):
            window_count += 1
            if "focused:true" in line:
                m = re.search(r"pkg:(\S+)", line)
                if m:
                    focused_pkg = m.group(1)
        elif line.startswith("node_"):
            node_count += 1
    return {
        "focused_package": focused_pkg,
        "window_count": window_count,
        "node_count": node_count,
        "char_length": len(screen_text),
    }


def run_workflow(
    workflow: str | WorkflowSpec,
    params: Mapping[str, Any] | None = None,
    *,
    client: ArcMcpClient,
    workflows_dir: str | Path = DEFAULT_WORKFLOWS_DIR,
    telemetry: TelemetryWriter | None = None,
    ledger: AttemptLedger | None = None,
    allow_side_effects: bool = False,
    strict_tool_check: bool = True,
    approval_overrides: Mapping[str, str] | None = None,
    run_id: str | None = None,
    allow_gemini_decision: bool = False,
    decision_client: GeminiDecisionClient | LocalOllamaDecisionClient | LocalFirstDecisionRouter | None = None,
    max_escalations: int = MAX_ESCALATIONS_CAP,
) -> WorkflowRunResult:
    """Execute a validated declarative workflow with fallback selectors and local-first bounded escalation."""
    spec = workflow if isinstance(workflow, WorkflowSpec) else load_workflow(workflow, workflows_dir)
    active_run_id = run_id or f"wf-{uuid.uuid4().hex[:12]}"
    redactor: SecretRedactor = client.redactor
    hook_info = (
        {
            "enabled": spec.decision_hook.enabled,
            "purpose": spec.decision_hook.purpose,
            "trigger_on": list(spec.decision_hook.trigger_on),
            "max_escalations": spec.decision_hook.max_escalations,
        }
        if spec.decision_hook
        else None
    )

    if spec.risk_level == "side_effect" and not allow_side_effects:
        return WorkflowRunResult(
            workflow=spec.name,
            risk_level=spec.risk_level,
            run_id=active_run_id,
            status="halted",
            error_code="SIDE_EFFECT_BLOCKED",
            error_detail=f"Workflow '{spec.name}' is side_effect; pass allow_side_effects=True to run",
            steps_executed=0,
            total_llm_tokens=0,
            server_version=client.server_version,
            target_kind=client.target_kind,
            decision_hook=hook_info,
        )

    bound_params = resolve_params(spec, params)
    tmp_dir = Path(tempfile.gettempdir())
    writer = telemetry or TelemetryWriter(tmp_dir / f"arc_{active_run_id}.jsonl", redactor=redactor)
    attempt_ledger = ledger or AttemptLedger(tmp_dir / "arc_workflow_ledger.json")
    runner = DeterministicRunner(
        client=client,
        telemetry=writer,
        ledger=attempt_ledger,
        strict_tool_check=strict_tool_check,
        run_id=active_run_id,
    )

    step_outputs: list[dict[str, Any]] = []
    extracted: dict[str, Any] = {}
    decisions: list[dict[str, Any]] = []
    approvals = dict(approval_overrides or {})
    escalations_used = 0
    hook_cap = spec.decision_hook.max_escalations if (spec.decision_hook and spec.decision_hook.enabled) else 0
    effective_cap = min(max(0, int(max_escalations)), hook_cap, MAX_ESCALATIONS_CAP)

    def _maybe_escalate(trigger_code: str, context_text: str, step_label: str) -> None:
        nonlocal escalations_used
        if not allow_gemini_decision or not spec.decision_hook or not spec.decision_hook.enabled:
            return
        if trigger_code not in spec.decision_hook.trigger_on:
            return
        if escalations_used >= effective_cap:
            raise PolicyViolation(
                "MAX_ESCALATIONS_EXCEEDED",
                f"Gemini escalation cap ({effective_cap}) reached for '{spec.name}'",
                step_id=step_label,
            )
        escalations_used += 1
        dclient = decision_client or LocalFirstDecisionRouter(
            local_client=LocalOllamaDecisionClient.from_env(redactor=redactor),
            allow_cloud_fallback=False,
        )
        raw_outcome = dclient.decide(
            purpose=spec.decision_hook.purpose,
            untrusted_context=context_text,
            trigger_code=trigger_code,
        )
        if hasattr(raw_outcome, "outcome"):
            outcome = raw_outcome.outcome
            provider = raw_outcome.provider
            decision_dict = raw_outcome.to_dict()
        else:
            outcome = raw_outcome
            provider = "ollama_local" if isinstance(dclient, LocalOllamaDecisionClient) else "gemini_cloud"
            decision_dict = outcome.to_dict()
            decision_dict["provider"] = provider
        writer.emit(
            TelemetryRecord(
                run_id=active_run_id,
                step_id=f"decision-{escalations_used}-{step_label}",
                tool="local_decision" if provider == "ollama_local" else "gemini_decision",
                latency_ms=outcome.latency_ms,
                status="ok",
                llm_tokens=outcome.total_tokens,
                error_code=None,
                server_version=client.server_version,
                target_kind=client.target_kind,
            )
        )
        decisions.append(decision_dict)

    try:
        runner.initialize_and_preflight()
        for wstep in spec.steps:
            resolved_args = {
                k: _substitute_value(v, bound_params, spec.params)
                for k, v in wstep.arguments.items()
            }
            step_spec = StepSpec(
                step_id=wstep.step_id,
                tool=wstep.tool,
                arguments=resolved_args,
                target_metadata=wstep.target_metadata,
                approval_hash=approvals.get(wstep.step_id) or wstep.approval_hash,
                action_key=wstep.action_key,
            )
            used_fallback_idx: int | None = None
            try:
                res = runner.execute_step(step_spec)
            except PolicyViolation as step_exc:
                if step_exc.error_code != "MISSING_NODE" or not wstep.fallback_selectors:
                    raise
                res = None
                last_exc: PolicyViolation = step_exc
                for fb_idx, fb in enumerate(wstep.fallback_selectors):
                    fb_resolved = {
                        k: _substitute_value(v, bound_params, spec.params) for k, v in fb.items()
                    }
                    alt_args = {
                        k: v for k, v in resolved_args.items() if k not in {"node_id", "by", "value", "exact_match"}
                    }
                    alt_args.update(fb_resolved)
                    alt_spec = StepSpec(
                        step_id=f"{wstep.step_id}-fb{fb_idx + 1}",
                        tool=wstep.tool,
                        arguments=alt_args,
                        target_metadata=wstep.target_metadata,
                        approval_hash=approvals.get(wstep.step_id) or wstep.approval_hash,
                        action_key=wstep.action_key,
                    )
                    try:
                        res = runner.execute_step(alt_spec)
                        used_fallback_idx = fb_idx
                        break
                    except PolicyViolation as fb_exc:
                        if fb_exc.error_code != "MISSING_NODE":
                            raise
                        last_exc = fb_exc
                if res is None:
                    raise last_exc
            safe_text = redactor.redact_text(res.text)
            step_out: dict[str, Any] = {
                "step_id": wstep.step_id,
                "tool": wstep.tool,
                "status": "ok",
                "output_chars": len(safe_text),
            }
            if used_fallback_idx is not None:
                step_out["fallback_selector_used"] = used_fallback_idx
            step_outputs.append(step_out)
            if wstep.extract == "notifications":
                kw = str(bound_params.get(wstep.filter_param, "")) if wstep.filter_param else ""
                extracted["notifications"] = extract_status_bar_notifications(safe_text, keyword=kw)
                if allow_gemini_decision and extracted["notifications"]["count"] > 0:
                    _maybe_escalate(
                        "TRIAGE",
                        json.dumps(extracted["notifications"], ensure_ascii=False),
                        wstep.step_id,
                    )
            elif wstep.extract == "screen_summary":
                extracted["screen_summary"] = _extract_screen_summary(safe_text)

        summary = summarize_latencies(writer.records)
        return WorkflowRunResult(
            workflow=spec.name,
            risk_level=spec.risk_level,
            run_id=active_run_id,
            status="ok",
            error_code=None,
            error_detail=None,
            steps_executed=len(writer.records),
            total_llm_tokens=int(summary["total_llm_tokens"]),
            server_version=client.server_version,
            target_kind=client.target_kind,
            step_outputs=step_outputs,
            extracted=extracted,
            telemetry_summary=summary,
            decision_hook=hook_info,
            decisions=decisions,
        )
    except (PolicyViolation, McpClientError, GeminiDecisionError) as exc:
        if (
            allow_gemini_decision
            and isinstance(exc, PolicyViolation)
            and spec.decision_hook
            and spec.decision_hook.enabled
            and exc.error_code in spec.decision_hook.trigger_on
            and escalations_used < effective_cap
        ):
            try:
                _maybe_escalate(
                    exc.error_code,
                    redactor.redact_text(str(exc)),
                    exc.step_id or "workflow",
                )
            except (PolicyViolation, GeminiDecisionError) as d_exc:
                writer.emit(
                    TelemetryRecord(
                        run_id=active_run_id,
                        step_id=f"decision-{escalations_used}-error",
                        tool="gemini_decision",
                        latency_ms=0.0,
                        status="halted",
                        llm_tokens=0,
                        error_code=d_exc.error_code,
                        server_version=client.server_version,
                        target_kind=client.target_kind,
                    )
                )
                exc = d_exc
        summary = summarize_latencies(writer.records)
        return WorkflowRunResult(
            workflow=spec.name,
            risk_level=spec.risk_level,
            run_id=active_run_id,
            status="halted",
            error_code=exc.error_code,
            error_detail=redactor.redact_text(str(exc)),
            steps_executed=len(writer.records),
            total_llm_tokens=int(summary["total_llm_tokens"]),
            server_version=client.server_version,
            target_kind=client.target_kind,
            step_outputs=step_outputs,
            extracted=extracted,
            telemetry_summary=summary,
            decision_hook=hook_info,
            decisions=decisions,
        )
