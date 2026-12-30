"""Redacting append-only JSONL telemetry and p50/p95 latency summaries."""

from __future__ import annotations

import json
import math
import os
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

REDACTED = "[REDACTED]"
REDACTED_PWD = "[REDACTED_PWD]"

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[^\s\"',;}\]\\]+")
_AUTH_KV_RE = re.compile(
    r"(?i)(\bauthorization\b\s*[:=]\s*)"
    r"(?:(?:Bearer|Basic|Digest)\s+[^\s\"',;}\]\\]+|\"[^\"]*\"|'[^']*'|[^\s,;}\]\\]+)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)(\b(?:token|access_token|refresh_token|api[_-]?key|secret|password|cookie|set-cookie)\b\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]\\]+)"
)
_LEGEND_LINE_RE = re.compile(r"(?i)^\s*note\s*:\s*flags\s*:\s*on=onscreen\b")
_PWD_LINE_RE = re.compile(
    r"(?i)(?:\[[^\]]*\bpwd\b[^\]]*\]|\bflags\s*[:=]\s*[^\s]*\bpwd\b|\bpwd\s*[:=]\s*(?:true|1)\b)"
)
_QUOTED_VALUE_RE = re.compile(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')')
_TEXT_ATTR_RE = re.compile(
    r"(?i)(\b(?:text|value|content_desc|new_text|search)\b\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\]]+)"
)
_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "bearer",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "password",
        "pwd",
        "cookie",
        "set-cookie",
    }
)
_PWD_VALUE_KEYS = frozenset({"text", "value", "content_desc", "new_text", "search", "raw"})


def _is_pwd_flagged_node(obj: dict[str, Any]) -> bool:
    for key in ("pwd", "is_password", "isPassword", "password"):
        val = obj.get(key)
        if val is True:
            return True
    flags = obj.get("flags")
    if isinstance(flags, str):
        tokens = re.split(r"[\s,|;\[\]]+", flags.lower())
        if "pwd" in tokens or "password" in tokens:
            return True
    elif isinstance(flags, (list, tuple, set)):
        lowered = {str(item).strip().lower() for item in flags}
        if "pwd" in lowered or "password" in lowered:
            return True
    return False


def redact_pwd_lines(text: str) -> str:
    """Scrub values on lines belonging to pwd-flagged accessibility nodes."""
    if not text:
        return text
    lines = text.splitlines()
    scrubbed: list[str] = []
    for line in lines:
        if _LEGEND_LINE_RE.match(line):
            scrubbed.append(line)
            continue
        if _PWD_LINE_RE.search(line):
            line = _TEXT_ATTR_RE.sub(lambda m: f'{m.group(1)}"{REDACTED_PWD}"', line)
            line = _QUOTED_VALUE_RE.sub(f'"{REDACTED_PWD}"', line)
        scrubbed.append(line)
    return "\n".join(scrubbed)


class SecretRedactor:
    """Scrubs Authorization headers, Bearer tokens, explicit secrets, and pwd text."""

    def __init__(self, extra_secrets: Iterable[str] = ()) -> None:
        cleaned = {
            s
            for s in extra_secrets
            if isinstance(s, str) and len(s) >= 4 and not s.startswith("<")
        }
        # Longest first so superstrings are replaced before substrings.
        self._secrets: tuple[str, ...] = tuple(sorted(cleaned, key=len, reverse=True))

    @classmethod
    def from_env(
        cls,
        env_keys: Sequence[str] = ("ARC_MCP_BEARER_TOKEN",),
        extra_secrets: Iterable[str] = (),
    ) -> "SecretRedactor":
        secrets = list(extra_secrets)
        for key in env_keys:
            val = os.environ.get(key)
            if val:
                secrets.append(val)
        return cls(secrets)

    def redact_text(self, value: str) -> str:
        if not value:
            return value
        # Scrub pwd-flagged node lines first so header regexes cannot eat [..,pwd] markers.
        out = redact_pwd_lines(value)
        out = _BEARER_RE.sub(f"Bearer {REDACTED}", out)
        out = _AUTH_KV_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
        out = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
        for secret in self._secrets:
            if secret in out:
                out = out.replace(secret, REDACTED)
        return out

    def redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            is_pwd_node = _is_pwd_flagged_node(value)
            out: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                key_l = key_str.lower()
                if key_l in _SENSITIVE_KEYS and not isinstance(v, bool):
                    out[key_str] = REDACTED
                elif is_pwd_node and key_l in _PWD_VALUE_KEYS:
                    out[key_str] = REDACTED_PWD
                else:
                    out[key_str] = self.redact_obj(v)
            return out
        if isinstance(value, list):
            return [self.redact_obj(item) for item in value]
        if isinstance(value, tuple):
            return [self.redact_obj(item) for item in value]
        return value


@dataclass(frozen=True)
class TelemetryRecord:
    """Single step JSONL telemetry row for Approach A / Approach B gating."""

    run_id: str
    step_id: str
    tool: str
    latency_ms: float
    status: str
    llm_tokens: int
    error_code: str | None
    server_version: str
    target_kind: str

    def to_dict(self, redactor: SecretRedactor | None = None) -> dict[str, Any]:
        raw = asdict(self)
        raw["latency_ms"] = round(max(0.0, float(raw["latency_ms"])), 2)
        raw["llm_tokens"] = max(0, int(raw["llm_tokens"]))
        if redactor is not None:
            return redactor.redact_obj(raw)
        return raw


class TelemetryWriter:
    """Append-only redacting JSONL writer."""

    def __init__(self, path: str | Path, redactor: SecretRedactor | None = None) -> None:
        self.path = Path(path)
        self.redactor = redactor or SecretRedactor.from_env()
        self.records: list[dict[str, Any]] = []

    def emit(self, record: TelemetryRecord) -> dict[str, Any]:
        payload = record.to_dict(self.redactor)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(payload, separators=(",", ":"), sort_keys=False, allow_nan=False)
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
            fh.flush()
        self.records.append(payload)
        return payload


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Read telemetry JSONL lines back into dictionaries."""
    target = Path(path)
    if not target.exists():
        return []
    rows: list[dict[str, Any]] = []
    with target.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                rows.append(json.loads(stripped))
    return rows


def _percentile(sorted_values: Sequence[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(float(sorted_values[0]), 2)
    pos = (len(sorted_values) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return round(float(sorted_values[lo]), 2)
    weight = pos - lo
    interp = sorted_values[lo] * (1.0 - weight) + sorted_values[hi] * weight
    return round(float(interp), 2)


def summarize_latencies(
    records: Sequence[dict[str, Any] | TelemetryRecord],
    kotlin_gate_p95_ms: float = 250.0,
) -> dict[str, Any]:
    """Compute overall and per-tool p50/p95 latency summaries."""
    rows = [r.to_dict() if isinstance(r, TelemetryRecord) else r for r in records]
    latencies = sorted(float(r.get("latency_ms", 0.0)) for r in rows)
    by_tool_raw: dict[str, list[float]] = defaultdict(list)
    ok_count = 0
    error_count = 0
    total_tokens = 0
    target_kinds: set[str] = set()

    for r in rows:
        by_tool_raw[str(r.get("tool", "unknown"))].append(float(r.get("latency_ms", 0.0)))
        if r.get("status") == "ok":
            ok_count += 1
        else:
            error_count += 1
        total_tokens += int(r.get("llm_tokens", 0))
        if r.get("target_kind"):
            target_kinds.add(str(r["target_kind"]))

    by_tool: dict[str, dict[str, Any]] = {}
    for tool_name, vals in sorted(by_tool_raw.items()):
        svals = sorted(vals)
        by_tool[tool_name] = {
            "count": len(svals),
            "p50_ms": _percentile(svals, 0.50),
            "p95_ms": _percentile(svals, 0.95),
            "max_ms": round(float(svals[-1]), 2),
        }

    p50 = _percentile(latencies, 0.50)
    p95 = _percentile(latencies, 0.95)
    is_live = bool(target_kinds) and "mock" not in target_kinds
    return {
        "count": len(rows),
        "ok_count": ok_count,
        "error_count": error_count,
        "total_llm_tokens": total_tokens,
        "total_latency_ms": round(sum(latencies), 2),
        "p50_latency_ms": p50,
        "p95_latency_ms": p95,
        "max_latency_ms": round(float(latencies[-1]), 2) if latencies else 0.0,
        "by_tool": by_tool,
        "kotlin_port_gate": {
            "threshold_p95_ms": round(float(kotlin_gate_p95_ms), 2),
            "live_data": is_live,
            "recommend_kotlin_port": bool(is_live and p95 > kotlin_gate_p95_ms),
        },
    }
