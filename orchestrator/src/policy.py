"""Allowlist policy, fail-closed screen guards, HITL gate, and attempt ledger."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

ALLOWED_BASE_TOOLS: frozenset[str] = frozenset(
    {
        "android_open_app",
        "android_open_uri",
        "android_wait_for_node",
        "android_click_node",
        "android_type_replace_text",
        "android_scroll_to_node",
        "android_get_screen_state",
    }
)
VALID_SELECTORS: frozenset[str] = frozenset(
    {"text", "content_desc", "resource_id", "class_name"}
)
VALID_DIRECTIONS: frozenset[str] = frozenset({"up", "down", "left", "right"})
MAX_SCROLLS = 5
MAX_WAIT_TIMEOUT_MS = 30000
MAX_REPLACE_SEARCH_CHARS = 10000
MAX_REPLACE_NEW_TEXT_CHARS = 2000

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_SHELL_TOOL_RE = re.compile(r"(?i)(?:^|_)android_shell(?:_|$)")
_PREFIXED_ALLOWED_RE = re.compile(
    r"^(?:(?P<prefix>[a-z0-9_]+_))?(?P<base>"
    + "|".join(sorted(ALLOWED_BASE_TOOLS))
    + r")$"
)
_URI_BAD_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_LEGEND_LINE_RE = re.compile(r"(?i)^\s*note\s*:\s*flags\s*:\s*on=onscreen\b")
_TRUNCATED_RE = re.compile(r"(?i)(?:\.\.\.truncated|\[truncated\])")
_PWD_LINE_RE = re.compile(
    r"(?i)(?:\[[^\]]*\bpwd\b[^\]]*\]|\bflags\s*[:=]\s*[^\s]*\bpwd\b|\bpwd\s*[:=]\s*(?:true|1)\b)"
)
_LOGIN_WALL_RE = re.compile(
    r"(?i)\b(?:"
    r"sign\s+in\s+to\s+continue|"
    r"log\s+in\s+to\s+continue|"
    r"enter\s+(?:your\s+)?password|"
    r"password\s+required|"
    r"two-factor\s+authentication|"
    r"verify\s+your\s+identity|"
    r"login\s+required|"
    r"enter\s+(?:your\s+)?(?:verification|one-time|otp)\s+code|"
    r"unlock\s+with\s+(?:pin|password|pattern)"
    r")\b"
)
_CAPTCHA_RE = re.compile(
    r"(?i)\b(?:"
    r"captcha|"
    r"recaptcha|"
    r"hcaptcha|"
    r"turnstile|"
    r"verify\s+you\s+are\s+human|"
    r"i'?m\s+not\s+a\s+robot|"
    r"select\s+all\s+(?:images|squares)\s+with"
    r")\b"
)
_SENSITIVE_ACTION_WORDS = frozenset({"apply", "submit", "send", "confirm"})
_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])")
_MISSING_NODE_TEXT_RE = re.compile(
    r"(?i)\b(?:node\s+not\s+found|no\s+node\s+(?:found|matched|in\s+the\s+current\s+screen\s+matches)|"
    r"no\s+matching\s+node|timed\s+out\s+waiting)\b"
)
_SCROLL_COUNT_RE = re.compile(r"(?i)\((\d+)\s+scroll\(s\)\)")


class PolicyViolation(Exception):
    """Fail-closed policy error carrying an explicit machine-readable error_code."""

    def __init__(
        self,
        error_code: str,
        message: str,
        step_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.step_id = step_id
        self.details = details or {}


@dataclass(frozen=True)
class ToolRegistry:
    """Verified mapping from canonical base tool names to server-exposed tool names."""

    prefix: str
    resolved_by_base: dict[str, str]
    discovered_tools: tuple[str, ...]

    def resolve(self, tool_name: str, step_id: str | None = None) -> tuple[str, str]:
        """Return (base_name, resolved_server_name) or fail closed."""
        if _SHELL_TOOL_RE.search(tool_name):
            raise PolicyViolation(
                "TOOL_NOT_ALLOWED",
                f"Shell tool '{tool_name}' is hard-denied pre-network",
                step_id=step_id,
            )
        match = _PREFIXED_ALLOWED_RE.match(tool_name)
        if not match:
            raise PolicyViolation(
                "TOOL_NOT_ALLOWED",
                f"Tool '{tool_name}' is not in the 7-tool allowlist",
                step_id=step_id,
            )
        prefix = match.group("prefix") or ""
        base = match.group("base")
        if prefix and prefix != self.prefix:
            raise PolicyViolation(
                "TOOL_NOT_ALLOWED",
                f"Tool prefix '{prefix}' does not match verified prefix '{self.prefix}'",
                step_id=step_id,
            )
        resolved = self.resolved_by_base.get(base)
        if not resolved:
            raise PolicyViolation(
                "MISSING_REQUIRED_TOOL",
                f"Allowlisted tool '{base}' is unavailable on server",
                step_id=step_id,
            )
        return base, resolved


@dataclass(frozen=True)
class ScreenInspection:
    """Metadata produced after running fail-closed screen checks."""

    trust_level: str
    has_untrusted_caution: bool
    node_count_hint: int = 0
    warnings: tuple[str, ...] = field(default_factory=tuple)


def default_tool_registry() -> ToolRegistry:
    """Unprefixed registry used for pre-network validation before tools/list completes."""
    return ToolRegistry(
        prefix="",
        resolved_by_base={name: name for name in sorted(ALLOWED_BASE_TOOLS)},
        discovered_tools=tuple(sorted(ALLOWED_BASE_TOOLS)),
    )


def resolve_tool_prefix(
    discovered_tools: Sequence[str],
    strict_tool_check: bool = True,
    step_id: str | None = None,
) -> ToolRegistry:
    """Verify tools/list output, fail closed on android_shell_*, and resolve prefix."""
    names = tuple(str(name).strip() for name in discovered_tools if str(name).strip())
    if strict_tool_check:
        forbidden = sorted(name for name in names if _SHELL_TOOL_RE.search(name))
        if forbidden:
            raise PolicyViolation(
                "TOOL_NOT_ALLOWED",
                f"Preflight rejected server exposing forbidden shell tool(s): {forbidden}",
                step_id=step_id,
            )

    matched_prefixes: set[str] = set()
    by_prefix: dict[str, dict[str, str]] = {}
    for name in names:
        m = _PREFIXED_ALLOWED_RE.match(name)
        if not m:
            continue
        prefix = m.group("prefix") or ""
        base = m.group("base")
        matched_prefixes.add(prefix)
        by_prefix.setdefault(prefix, {})[base] = name

    if not matched_prefixes:
        raise PolicyViolation(
            "MISSING_REQUIRED_TOOL",
            "Server did not expose any of the 7 allowlisted UI tools",
            step_id=step_id,
        )
    if len(matched_prefixes) > 1:
        raise PolicyViolation(
            "TOOL_NOT_ALLOWED",
            f"Ambiguous tool prefixes detected: {sorted(matched_prefixes)}",
            step_id=step_id,
        )

    prefix = next(iter(matched_prefixes))
    resolved = by_prefix[prefix]
    missing = sorted(ALLOWED_BASE_TOOLS - set(resolved.keys()))
    if missing:
        raise PolicyViolation(
            "MISSING_REQUIRED_TOOL",
            f"Server missing required allowlisted tool(s): {missing}",
            step_id=step_id,
        )
    return ToolRegistry(prefix=prefix, resolved_by_base=resolved, discovered_tools=names)


def _require_non_empty_str(
    args: Mapping[str, Any], key: str, tool_name: str, step_id: str | None
) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise PolicyViolation(
            "INVALID_PARAMS",
            f"{tool_name} requires non-empty string '{key}'",
            step_id=step_id,
        )
    return val


def _validate_exact_keys(
    args: Mapping[str, Any],
    allowed: frozenset[str],
    tool_name: str,
    step_id: str | None,
) -> None:
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        raise PolicyViolation(
            "INVALID_PARAMS",
            f"{tool_name} received disallowed parameter(s): {extra}",
            step_id=step_id,
        )


def _validate_target(
    args: Mapping[str, Any], tool_name: str, step_id: str | None
) -> None:
    has_node_id = "node_id" in args
    has_by = "by" in args
    has_value = "value" in args
    has_exact = "exact_match" in args
    has_selector = has_by or has_value or has_exact

    if has_node_id and has_selector:
        raise PolicyViolation(
            "INVALID_PARAMS",
            f"{tool_name} accepts either 'node_id' OR selector ('by'/'value'), not both",
            step_id=step_id,
        )
    if not has_node_id and not has_selector:
        raise PolicyViolation(
            "INVALID_PARAMS",
            f"{tool_name} requires 'node_id' or selector ('by' and 'value')",
            step_id=step_id,
        )
    if has_node_id:
        _require_non_empty_str(args, "node_id", tool_name, step_id)
        return
    if not (has_by and has_value):
        raise PolicyViolation(
            "INVALID_PARAMS",
            f"{tool_name} selector requires both 'by' and 'value'",
            step_id=step_id,
        )
    by = args["by"]
    if not isinstance(by, str) or by not in VALID_SELECTORS:
        raise PolicyViolation(
            "INVALID_PARAMS",
            f"{tool_name} selector 'by' must be one of {sorted(VALID_SELECTORS)}",
            step_id=step_id,
        )
    _require_non_empty_str(args, "value", tool_name, step_id)
    if has_exact and not isinstance(args["exact_match"], bool):
        raise PolicyViolation(
            "INVALID_PARAMS",
            f"{tool_name} 'exact_match' must be a boolean",
            step_id=step_id,
        )


def validate_tool_call(
    tool_name: str,
    arguments: Mapping[str, Any],
    registry: ToolRegistry | None = None,
    step_id: str | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Validate tool allowlist + exact schema pre-network; return (base, resolved, args)."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise PolicyViolation("TOOL_NOT_ALLOWED", "Tool name must be non-empty", step_id=step_id)
    if not isinstance(arguments, Mapping):
        raise PolicyViolation("INVALID_PARAMS", "Arguments must be a mapping", step_id=step_id)

    active_registry = registry or default_tool_registry()
    base, resolved = active_registry.resolve(tool_name, step_id=step_id)
    args = dict(arguments)

    if base == "android_open_app":
        _validate_exact_keys(args, frozenset({"package_id"}), base, step_id)
        pkg = _require_non_empty_str(args, "package_id", base, step_id)
        if not _PACKAGE_RE.match(pkg):
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"Invalid Android package_id: '{pkg}'",
                step_id=step_id,
            )
    elif base == "android_open_uri":
        _validate_exact_keys(args, frozenset({"uri", "package_name"}), base, step_id)
        uri = _require_non_empty_str(args, "uri", base, step_id)
        if _URI_BAD_CHARS_RE.search(uri) or ":" not in uri:
            raise PolicyViolation("INVALID_PARAMS", "Invalid URI format", step_id=step_id)
        if "package_name" in args:
            pkg = _require_non_empty_str(args, "package_name", base, step_id)
            if not _PACKAGE_RE.match(pkg):
                raise PolicyViolation(
                    "INVALID_PARAMS",
                    f"Invalid package_name: '{pkg}'",
                    step_id=step_id,
                )
    elif base == "android_wait_for_node":
        _validate_exact_keys(args, frozenset({"by", "value", "timeout"}), base, step_id)
        by = args.get("by")
        if not isinstance(by, str) or by not in VALID_SELECTORS:
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"{base} 'by' must be one of {sorted(VALID_SELECTORS)}",
                step_id=step_id,
            )
        _require_non_empty_str(args, "value", base, step_id)
        timeout = args.get("timeout")
        if isinstance(timeout, bool) or not isinstance(timeout, int):
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"{base} 'timeout' must be an integer in 1..{MAX_WAIT_TIMEOUT_MS}",
                step_id=step_id,
            )
        if timeout < 1 or timeout > MAX_WAIT_TIMEOUT_MS:
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"{base} 'timeout' out of range 1..{MAX_WAIT_TIMEOUT_MS}: {timeout}",
                step_id=step_id,
            )
    elif base == "android_click_node":
        _validate_exact_keys(
            args, frozenset({"node_id", "by", "value", "exact_match"}), base, step_id
        )
        _validate_target(args, base, step_id)
    elif base == "android_type_replace_text":
        _validate_exact_keys(
            args,
            frozenset({"node_id", "by", "value", "exact_match", "search", "new_text"}),
            base,
            step_id,
        )
        _validate_target(args, base, step_id)
        search = args.get("search")
        new_text = args.get("new_text")
        if not isinstance(search, str) or len(search) < 1 or len(search) > MAX_REPLACE_SEARCH_CHARS:
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"{base} 'search' must be a string of length 1..{MAX_REPLACE_SEARCH_CHARS}",
                step_id=step_id,
            )
        if not isinstance(new_text, str) or len(new_text) > MAX_REPLACE_NEW_TEXT_CHARS:
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"{base} 'new_text' must be a string of length 0..{MAX_REPLACE_NEW_TEXT_CHARS}",
                step_id=step_id,
            )
    elif base == "android_scroll_to_node":
        _validate_exact_keys(
            args,
            frozenset({"node_id", "by", "value", "exact_match", "direction"}),
            base,
            step_id,
        )
        _validate_target(args, base, step_id)
        direction = args.get("direction")
        if not isinstance(direction, str) or direction not in VALID_DIRECTIONS:
            raise PolicyViolation(
                "INVALID_PARAMS",
                f"{base} 'direction' must be one of {sorted(VALID_DIRECTIONS)}",
                step_id=step_id,
            )
    elif base == "android_get_screen_state":
        _validate_exact_keys(
            args,
            frozenset({"include_screenshot", "include_offscreen", "include_hierarchy", "cursor"}),
            base,
            step_id,
        )
        if "include_screenshot" in args:
            if args["include_screenshot"] is not False:
                raise PolicyViolation(
                    "INVALID_PARAMS",
                    "android_get_screen_state requires include_screenshot=False",
                    step_id=step_id,
                )
        else:
            args["include_screenshot"] = False
        for bool_key in ("include_offscreen", "include_hierarchy"):
            if bool_key in args and not isinstance(args[bool_key], bool):
                raise PolicyViolation(
                    "INVALID_PARAMS",
                    f"{base} '{bool_key}' must be a boolean",
                    step_id=step_id,
                )
        if "cursor" in args:
            _require_non_empty_str(args, "cursor", base, step_id)

    return base, resolved, args


def enforce_scroll_limit(
    scroll_count: int, max_scrolls: int = MAX_SCROLLS, step_id: str | None = None
) -> None:
    """Enforce hard maximum scroll attempts (default 5)."""
    if scroll_count > max_scrolls:
        raise PolicyViolation(
            "MAX_ATTEMPTS_EXCEEDED",
            f"Scroll count {scroll_count} exceeded max limit {max_scrolls}",
            step_id=step_id,
        )


def _walk_structured_nodes(payload: Any) -> tuple[bool, int]:
    """Return (has_pwd_flag, node_count_hint) across nested dicts/lists."""
    has_pwd = False
    count = 0
    if isinstance(payload, dict):
        if any(k in payload for k in ("node_id", "class_name", "flags", "bounds")):
            count += 1
        for key in ("pwd", "is_password", "isPassword", "password"):
            if payload.get(key) is True:
                has_pwd = True
        flags = payload.get("flags")
        if isinstance(flags, str):
            tokens = re.split(r"[\s,|;\[\]]+", flags.lower())
            if "pwd" in tokens or "password" in tokens:
                has_pwd = True
        elif isinstance(flags, (list, tuple, set)):
            lowered = {str(item).strip().lower() for item in flags}
            if "pwd" in lowered or "password" in lowered:
                has_pwd = True
        for val in payload.values():
            sub_pwd, sub_count = _walk_structured_nodes(val)
            has_pwd = has_pwd or sub_pwd
            count += sub_count
    elif isinstance(payload, list):
        for item in payload:
            sub_pwd, sub_count = _walk_structured_nodes(item)
            has_pwd = has_pwd or sub_pwd
            count += sub_count
    return has_pwd, count


def _collect_text(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    if isinstance(payload, (dict, list)):
        return json.dumps(payload, ensure_ascii=False)
    return str(payload) if payload is not None else ""


def inspect_screen_state(payload: Any, step_id: str | None = None) -> ScreenInspection:
    """Fail closed on truncated screen, pwd flag / login wall, or CAPTCHA."""
    raw_text = _collect_text(payload)
    has_caution = "CAUTION:" in raw_text
    warnings: list[str] = []
    if has_caution:
        warnings.append("UNTRUSTED_CAUTION_FRAMING")

    if _TRUNCATED_RE.search(raw_text):
        raise PolicyViolation(
            "TRUNCATED_SCREEN",
            "Screen or node output contains truncated content (...truncated)",
            step_id=step_id,
        )

    if _CAPTCHA_RE.search(raw_text):
        raise PolicyViolation(
            "CAPTCHA_DETECTED",
            "CAPTCHA or human-verification gate detected; halting fail-closed",
            step_id=step_id,
        )

    struct_pwd, node_count = _walk_structured_nodes(payload)
    filtered_lines = [
        line for line in raw_text.splitlines() if not _LEGEND_LINE_RE.match(line)
    ]
    filtered_text = "\n".join(filtered_lines)
    tsv_pwd = any(
        len(cols := line.split("\t")) >= 7
        and "pwd" in {tok.strip().lower() for tok in cols[6].split(",")}
        for line in filtered_lines
        if line.startswith("node_")
    )
    line_pwd = bool(_PWD_LINE_RE.search(filtered_text)) or tsv_pwd
    login_wall = bool(_LOGIN_WALL_RE.search(filtered_text))

    if struct_pwd or line_pwd or login_wall:
        raise PolicyViolation(
            "LOGIN_REQUIRED",
            "Password-flagged node or login wall detected; halting fail-closed",
            step_id=step_id,
        )

    return ScreenInspection(
        trust_level="untrusted",
        has_untrusted_caution=has_caution,
        node_count_hint=node_count,
        warnings=tuple(warnings),
    )


def assert_node_found(
    tool_base: str,
    text: str,
    data: Any,
    is_error: bool,
    step_id: str | None = None,
) -> int:
    """Fail closed with MISSING_NODE if node lookup or scroll failed; return scroll count."""
    if is_error:
        if _MISSING_NODE_TEXT_RE.search(text or ""):
            raise PolicyViolation("MISSING_NODE", f"{tool_base} target node not found", step_id=step_id)
        raise PolicyViolation("MISSING_NODE", f"{tool_base} returned error state", step_id=step_id)

    if isinstance(data, dict):
        if data.get("found") is False:
            raise PolicyViolation("MISSING_NODE", f"{tool_base} reported found=false", step_id=step_id)
        if tool_base == "android_wait_for_node" and data.get("found") is True and not data.get("node"):
            raise PolicyViolation("MISSING_NODE", f"{tool_base} returned empty node", step_id=step_id)

    if _MISSING_NODE_TEXT_RE.search(text or ""):
        raise PolicyViolation("MISSING_NODE", f"{tool_base} target node missing", step_id=step_id)

    if tool_base == "android_scroll_to_node":
        match = _SCROLL_COUNT_RE.search(text or "")
        if match:
            count = int(match.group(1))
            enforce_scroll_limit(count, MAX_SCROLLS, step_id=step_id)
            return count
    return 0


def is_sensitive_action(
    tool_base: str,
    arguments: Mapping[str, Any],
    target_metadata: Mapping[str, Any] | None = None,
) -> bool:
    """Return True if action targets Apply, Submit, Send, or Confirm."""
    if tool_base not in {"android_click_node", "android_type_replace_text"}:
        return False
    candidates: list[str] = []
    if (
        arguments.get("by") in {"text", "content_desc", "resource_id"}
        and isinstance(arguments.get("value"), str)
    ):
        candidates.append(arguments["value"])
    for key in ("label", "text", "content_desc"):
        val = arguments.get(key)
        if isinstance(val, str):
            candidates.append(val)
    if target_metadata:
        for key in ("label", "text", "content_desc"):
            val = target_metadata.get(key)
            if isinstance(val, str):
                candidates.append(val)
        actions = target_metadata.get("actions")
        if isinstance(actions, (list, tuple)):
            candidates.extend(str(a) for a in actions)
    for text in candidates:
        tokens = {tok.lower() for tok in _TOKEN_SPLIT_RE.split(text) if tok}
        if tokens & _SENSITIVE_ACTION_WORDS:
            return True
    return False


def compute_draft_hash(draft: Any) -> str:
    """Canonical SHA-256 hex digest of draft payload/arguments."""
    canonical = json.dumps(draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_approval_hash(step_id: str, node_id: str, draft_hash: str) -> str:
    """Bind HITL approval hash strictly to (step_id, node_id, draft_hash)."""
    canonical = json.dumps(
        {"step_id": step_id, "node_id": node_id, "draft_hash": draft_hash},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AttemptLedger:
    """Persistent atomic ledger enforcing HITL approval and max_attempts=1 before invocation."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicyViolation(
                "MAX_ATTEMPTS_EXCEEDED",
                f"Attempt ledger unreadable; failing closed ({type(exc).__name__})",
            ) from exc
        if not isinstance(raw, dict):
            raise PolicyViolation(
                "MAX_ATTEMPTS_EXCEEDED",
                "Attempt ledger root is not a JSON object; failing closed",
            )
        return raw

    def _save_atomic(self, state: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(state, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".ledger-", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def reserve_sensitive_action(
        self,
        *,
        action_key: str,
        step_id: str,
        node_id: str,
        draft_hash: str,
        approval_hash: str | None,
        max_attempts: int = 1,
    ) -> dict[str, Any]:
        """Validate HITL approval and persist submitted_once=True BEFORE network call."""
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise PolicyViolation(
                "INVALID_PARAMS",
                "max_attempts must be a positive integer",
                step_id=step_id,
            )
        state = self._load()
        entry = state.get(action_key, {})
        if not isinstance(entry, dict):
            raise PolicyViolation(
                "MAX_ATTEMPTS_EXCEEDED",
                f"Corrupt ledger entry for '{action_key}'; failing closed",
                step_id=step_id,
            )
        attempts_raw = entry.get("attempts", 0)
        if isinstance(attempts_raw, bool) or not isinstance(attempts_raw, int) or attempts_raw < 0:
            raise PolicyViolation(
                "MAX_ATTEMPTS_EXCEEDED",
                f"Corrupt attempt count for '{action_key}'; failing closed",
                step_id=step_id,
            )
        attempts = attempts_raw
        if entry.get("submitted_once") is True or attempts >= max_attempts:
            raise PolicyViolation(
                "MAX_ATTEMPTS_EXCEEDED",
                f"Sensitive action '{action_key}' already attempted (max_attempts={max_attempts})",
                step_id=step_id,
            )

        expected_hash = compute_approval_hash(step_id, node_id, draft_hash)
        if not approval_hash or not hmac.compare_digest(approval_hash, expected_hash):
            raise PolicyViolation(
                "HITL_REQUIRED",
                f"Explicit HITL approval hash required for step '{step_id}' node '{node_id}'",
                step_id=step_id,
                details={"expected_draft_hash": draft_hash},
            )

        new_entry = {
            "step_id": step_id,
            "node_id": node_id,
            "draft_hash": draft_hash,
            "approval_hash": expected_hash,
            "submitted_once": True,
            "attempts": attempts + 1,
            "recorded_at_epoch": round(time.time(), 3),
        }
        state[action_key] = new_entry
        self._save_atomic(state)
        return new_entry
