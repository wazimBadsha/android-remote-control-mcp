"""Deterministic UI accessibility tree pruner, screen hash, and state diffing (0 LLM tokens)."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from .telemetry import REDACTED_PWD, SecretRedactor

_WINDOW_RE = re.compile(r"^--- window:(\S+)\s+.*?\bpkg:(\S+).*?\bfocused:(true|false)\b")
_INTERACTIVE_FLAGS = frozenset({"clk", "lclk", "edt", "scr", "foc"})
_SHORT_CLASS_RE = re.compile(r"^(?:android\.widget\.|android\.view\.|androidx\.[^.]+\.)")


@dataclass(frozen=True)
class ScreenNode:
    """Single normalized node parsed from android_get_screen_state text output."""

    node_id: str
    window_pkg: str
    cls: str
    text: str
    desc: str
    res_id: str
    bounds: str
    flags: tuple[str, ...]

    @property
    def is_pwd(self) -> bool:
        return "pwd" in self.flags

    @property
    def is_interactive(self) -> bool:
        return bool(_INTERACTIVE_FLAGS.intersection(self.flags))

    @property
    def is_labeled(self) -> bool:
        return (bool(self.text) and self.text != "-") or (bool(self.desc) and self.desc != "-")

    def signature(self) -> dict[str, Any]:
        return {
            "pkg": self.window_pkg,
            "cls": self.cls,
            "text": REDACTED_PWD if self.is_pwd else self.text,
            "desc": REDACTED_PWD if self.is_pwd else self.desc,
            "res_id": self.res_id,
            "bounds": self.bounds,
            "flags": list(self.flags),
        }

    def compact(self, *, max_text_chars: int = 80) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.node_id,
            "cls": _SHORT_CLASS_RE.sub("", self.cls),
        }
        if self.is_pwd:
            out["text"] = REDACTED_PWD
        else:
            if self.text and self.text != "-":
                out["text"] = self.text[:max_text_chars]
            if self.desc and self.desc != "-":
                out["desc"] = self.desc[:max_text_chars]
        if self.res_id and self.res_id != "-":
            out["res_id"] = self.res_id.split(":id/")[-1]
        if self.bounds and self.bounds != "-":
            out["b"] = self.bounds
        if self.flags:
            out["f"] = ",".join(self.flags)
        return out


@dataclass(frozen=True)
class ScreenSnapshot:
    """Parsed snapshot with deterministic SHA-256 screen hash."""

    screen_hash: str
    focused_package: str
    raw_chars: int
    nodes: tuple[ScreenNode, ...]


def parse_screen_nodes(
    screen_text: str,
    *,
    include_systemui: bool = False,
    redactor: SecretRedactor | None = None,
) -> ScreenSnapshot:
    """Parse ARC android_get_screen_state TSV output into normalized ScreenNodes."""
    scrubbed = redactor.redact_text(screen_text) if redactor is not None else screen_text
    current_pkg = "unknown"
    focused_pkg = "unknown"
    nodes: list[ScreenNode] = []

    for line in scrubbed.splitlines():
        win_m = _WINDOW_RE.match(line)
        if win_m:
            current_pkg = win_m.group(2)
            if win_m.group(3) == "true":
                focused_pkg = current_pkg
            continue
        if not include_systemui and current_pkg == "com.android.systemui":
            continue
        if not line.startswith("node_"):
            continue
        cols = line.split("\t")
        if len(cols) < 7:
            continue
        nid, cls, txt, desc, res_id, bounds, flags_raw = cols[:7]
        flags = tuple(tok.strip().lower() for tok in flags_raw.split(",") if tok.strip())
        safe_txt = REDACTED_PWD if "pwd" in flags else txt
        safe_desc = REDACTED_PWD if "pwd" in flags else desc
        nodes.append(
            ScreenNode(
                node_id=nid,
                window_pkg=current_pkg,
                cls=cls,
                text=safe_txt,
                desc=safe_desc,
                res_id=res_id,
                bounds=bounds,
                flags=flags,
            )
        )

    canonical = json.dumps(
        [
            [n.window_pkg, n.cls, n.text, n.desc, n.res_id, n.flags]
            for n in nodes
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    screen_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return ScreenSnapshot(
        screen_hash=screen_hash,
        focused_package=focused_pkg,
        raw_chars=len(screen_text),
        nodes=tuple(nodes),
    )


def digest_screen_state(
    screen_text: str,
    *,
    max_nodes: int = 40,
    max_text_chars: int = 80,
    include_systemui: bool = False,
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Prune raw accessibility tree to compact interactive/labeled nodes + SHA-256 hash."""
    snap = parse_screen_nodes(screen_text, include_systemui=include_systemui, redactor=redactor)
    kept_raw = [n for n in snap.nodes if n.is_interactive or n.is_labeled]
    cap = max(1, int(max_nodes))
    truncated = len(kept_raw) > cap
    kept = [n.compact(max_text_chars=max_text_chars) for n in kept_raw[:cap]]
    digest: dict[str, Any] = {
        "mode": "digest",
        "screen_hash": snap.screen_hash,
        "focused_package": snap.focused_package,
        "total_nodes": len(snap.nodes),
        "kept_nodes": len(kept),
        "truncated": truncated,
        "nodes": kept,
    }
    digest_chars = len(json.dumps(digest, ensure_ascii=False, separators=(",", ":")))
    reduction = (
        round((1.0 - (digest_chars / snap.raw_chars)) * 100.0, 1)
        if snap.raw_chars > 0
        else 0.0
    )
    digest["raw_chars"] = snap.raw_chars
    digest["digest_chars"] = digest_chars
    digest["reduction_pct"] = max(0.0, reduction)
    return digest


def diff_screen_states(
    prev: str | ScreenSnapshot,
    curr: str | ScreenSnapshot,
    *,
    max_changes: int = 40,
    max_text_chars: int = 80,
    include_systemui: bool = False,
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Return only added, removed, and modified interactive/labeled nodes between two snapshots."""
    prev_snap = (
        prev
        if isinstance(prev, ScreenSnapshot)
        else parse_screen_nodes(prev, include_systemui=include_systemui, redactor=redactor)
    )
    curr_snap = (
        curr
        if isinstance(curr, ScreenSnapshot)
        else parse_screen_nodes(curr, include_systemui=include_systemui, redactor=redactor)
    )

    prev_map = {n.node_id: n for n in prev_snap.nodes if n.is_interactive or n.is_labeled}
    curr_map = {n.node_id: n for n in curr_snap.nodes if n.is_interactive or n.is_labeled}

    added: list[dict[str, Any]] = []
    removed: list[str] = []
    modified: list[dict[str, Any]] = []
    unchanged = 0

    for nid, node in curr_map.items():
        if nid not in prev_map:
            added.append(node.compact(max_text_chars=max_text_chars))
        else:
            old = prev_map[nid]
            changes: dict[str, Any] = {}
            if old.text != node.text:
                changes["text"] = node.text[:max_text_chars]
            if old.desc != node.desc:
                changes["desc"] = node.desc[:max_text_chars]
            if old.flags != node.flags:
                changes["f"] = ",".join(node.flags)
            if old.bounds != node.bounds:
                changes["b"] = node.bounds
            if changes:
                modified.append({"id": nid, "changes": changes})
            else:
                unchanged += 1

    for nid in prev_map:
        if nid not in curr_map:
            removed.append(nid)

    cap = max(1, int(max_changes))
    total_changes = len(added) + len(removed) + len(modified)
    truncated = total_changes > cap
    if truncated:
        added = added[:cap]
        rem_cap = max(0, cap - len(added))
        modified = modified[:rem_cap]
        rem_cap = max(0, rem_cap - len(modified))
        removed = removed[:rem_cap]

    return {
        "mode": "diff",
        "prev_hash": prev_snap.screen_hash,
        "curr_hash": curr_snap.screen_hash,
        "focused_package": curr_snap.focused_package,
        "changed": bool(prev_snap.screen_hash != curr_snap.screen_hash or total_changes > 0),
        "unchanged_count": unchanged,
        "truncated": truncated,
        "added": added,
        "removed": removed,
        "modified": modified,
    }
