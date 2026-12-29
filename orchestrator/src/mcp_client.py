"""Streamable HTTP POST /mcp client (stdlib-only) with env-var auth and redaction."""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .telemetry import SecretRedactor

PROTOCOL_VERSION = "2025-03-26"
DEFAULT_TIMEOUT_SEC = 20.0

_PLACEHOLDER_RE = re.compile(r"(?i)(?:<[^>]*>|REPLACE|YOUR_|EXAMPLE|PLACEHOLDER)")
_BAD_TOKEN_RE = re.compile(r"[\s\r\n\x00-\x1f\x7f]")

TransportFn = Callable[
    [str, dict[str, str], dict[str, Any], float],
    tuple[int, Mapping[str, str], str],
]


class McpClientError(RuntimeError):
    """Redacted client/transport error carrying an explicit error_code."""

    def __init__(self, message: str, error_code: str = "MCP_TRANSPORT_ERROR") -> None:
        super().__init__(message)
        self.error_code = error_code


@dataclass(frozen=True)
class ToolCallResult:
    """Normalized MCP tools/call response payload."""

    text: str
    data: Any
    is_error: bool
    raw_result: dict[str, Any]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent Authorization Bearer token leakage across HTTP redirects."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise McpClientError(
            f"Refusing HTTP {code} redirect to prevent credential leakage",
            error_code="MCP_REDIRECT_BLOCKED",
        )


def classify_target_kind(url: str, is_mock: bool = False) -> str:
    """Classify target endpoint as mock, local, or tunnel."""
    if is_mock:
        return "mock"
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host in {"127.0.0.1", "localhost", "::1"}:
        return "local"
    if host:
        return "tunnel"
    return "unknown"


def validate_endpoint_url(url: str) -> str:
    """Validate Streamable HTTP URL from env without allowing placeholders or bad schemes."""
    if not isinstance(url, str) or not url.strip():
        raise McpClientError(
            "ARC_MCP_URL is required (env-var only)",
            error_code="AUTH_CONFIG_ERROR",
        )
    cleaned = url.strip()
    if _PLACEHOLDER_RE.search(cleaned):
        raise McpClientError(
            "ARC_MCP_URL contains an unreplaced placeholder",
            error_code="AUTH_CONFIG_ERROR",
        )
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise McpClientError(
            "ARC_MCP_URL must be a valid http(s) URL",
            error_code="AUTH_CONFIG_ERROR",
        )
    if parsed.username or parsed.password:
        raise McpClientError(
            "ARC_MCP_URL must not embed userinfo credentials",
            error_code="AUTH_CONFIG_ERROR",
        )
    if not parsed.path.rstrip("/").endswith("/mcp"):
        cleaned = cleaned.rstrip("/") + "/mcp"
    return cleaned


def validate_bearer_token(token: str) -> str:
    """Validate Bearer token from env without logging or accepting placeholders/CRLF."""
    if not isinstance(token, str) or not token.strip():
        raise McpClientError(
            "ARC_MCP_BEARER_TOKEN is required (env-var only)",
            error_code="AUTH_CONFIG_ERROR",
        )
    cleaned = token.strip()
    if _PLACEHOLDER_RE.search(cleaned):
        raise McpClientError(
            "ARC_MCP_BEARER_TOKEN contains an unreplaced placeholder",
            error_code="AUTH_CONFIG_ERROR",
        )
    if _BAD_TOKEN_RE.search(cleaned):
        raise McpClientError(
            "ARC_MCP_BEARER_TOKEN contains whitespace or control characters",
            error_code="AUTH_CONFIG_ERROR",
        )
    return cleaned


def _parse_mcp_body(content_type: str, body: str, redactor: SecretRedactor) -> dict[str, Any]:
    """Parse Streamable HTTP response body in JSON or SSE (text/event-stream) format."""
    if not body or not body.strip():
        raise McpClientError("Empty MCP response body", error_code="MCP_PROTOCOL_ERROR")
    ctype = (content_type or "").lower()
    if "text/event-stream" in ctype or body.lstrip().startswith("data:") or "\ndata:" in body:
        data_lines: list[str] = []
        last_event: dict[str, Any] | None = None
        def _load_sse_chunk(chunk: str) -> dict[str, Any] | None:
            try:
                parsed_chunk = json.loads(chunk)
            except json.JSONDecodeError as exc:
                raise McpClientError(
                    redactor.redact_text(f"Invalid JSON in SSE event: {exc.msg}"),
                    error_code="MCP_PROTOCOL_ERROR",
                ) from None
            if isinstance(parsed_chunk, dict) and ("result" in parsed_chunk or "error" in parsed_chunk):
                return parsed_chunk
            return None

        for line in body.splitlines():
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
            elif not line.strip() and data_lines:
                chunk = "\n".join(data_lines).strip()
                data_lines.clear()
                if chunk and chunk != "[DONE]":
                    event = _load_sse_chunk(chunk)
                    if event is not None:
                        last_event = event
        if data_lines:
            chunk = "\n".join(data_lines).strip()
            if chunk and chunk != "[DONE]":
                event = _load_sse_chunk(chunk)
                if event is not None:
                    last_event = event
        if last_event is None:
            raise McpClientError(
                "No JSON-RPC payload found in SSE response",
                error_code="MCP_PROTOCOL_ERROR",
            )
        return last_event
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise McpClientError(
            redactor.redact_text(f"Invalid JSON in MCP response: {exc.msg}"),
            error_code="MCP_PROTOCOL_ERROR",
        ) from exc
    if not isinstance(parsed, dict):
        raise McpClientError("MCP response root must be a JSON object", error_code="MCP_PROTOCOL_ERROR")
    return parsed


def _build_https_context() -> ssl.SSLContext:
    """Build strict stdlib TLS 1.2+ context with HTTP/1.1 ALPN for urllib compatibility."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    return ctx


def _format_transport_error(exc: BaseException, method: str, redactor: SecretRedactor) -> str:
    """Format a safe, redacted transport error summary (redact before truncating)."""
    reason = getattr(exc, "reason", None)
    if isinstance(reason, BaseException):
        reason_type = type(reason).__name__
        reason_msg = getattr(reason, "verify_message", None) or str(reason)
        if reason_msg:
            detail = f"{type(exc).__name__}({reason_type}: {reason_msg})"
        else:
            detail = f"{type(exc).__name__}({reason_type})"
    elif reason is not None and str(reason):
        detail = f"{type(exc).__name__}({reason})"
    else:
        msg = str(exc)
        detail = f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
    return redactor.redact_text(f"Transport failure calling '{method}': {detail}")[:400]


def _default_urllib_transport(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_sec: float,
) -> tuple[int, Mapping[str, str], str]:
    body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url=url, data=body_bytes, headers=headers, method="POST")
    https_handler = urllib.request.HTTPSHandler(context=_build_https_context())
    opener = urllib.request.build_opener(_NoRedirectHandler(), https_handler)
    with opener.open(req, timeout=timeout_sec) as resp:
        status = int(resp.getcode())
        resp_headers = {k: v for k, v in resp.headers.items()}
        resp_body = resp.read().decode("utf-8", errors="replace")
        return status, resp_headers, resp_body


def _lookup_header(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return ""


class ArcMcpClient:
    """Minimal deterministic Streamable HTTP MCP client."""

    def __init__(
        self,
        *,
        url: str,
        bearer_token: str,
        transport: TransportFn | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.url = validate_endpoint_url(url)
        self._bearer_token = validate_bearer_token(bearer_token)
        self._transport: TransportFn = transport or _default_urllib_transport
        self._is_mock = transport is not None
        self.target_kind = classify_target_kind(self.url, is_mock=self._is_mock)
        self.timeout_sec = float(timeout_sec)
        self.redactor = redactor or SecretRedactor.from_env(extra_secrets=(self._bearer_token,))
        self._next_id = 1
        self._session_id: str | None = None
        self.server_version: str = "unknown"

    @classmethod
    def from_env(
        cls,
        *,
        transport: TransportFn | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    ) -> "ArcMcpClient":
        url = os.environ.get("ARC_MCP_URL", "")
        token = os.environ.get("ARC_MCP_BEARER_TOKEN", "")
        return cls(
            url=url,
            bearer_token=token,
            transport=transport,
            timeout_sec=timeout_sec,
        )

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._bearer_token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        try:
            status, resp_headers, resp_body = self._transport(
                self.url,
                self._build_headers(),
                payload,
                self.timeout_sec,
            )
        except McpClientError as exc:
            raise McpClientError(
                self.redactor.redact_text(str(exc)),
                error_code=exc.error_code,
            ) from None
        except urllib.error.HTTPError as exc:
            reason = getattr(exc, "reason", "")
            msg = f"HTTP {exc.code} ({reason}) calling '{method}'" if reason else f"HTTP {exc.code} calling '{method}'"
            raise McpClientError(
                self.redactor.redact_text(msg)[:400],
                error_code="MCP_HTTP_ERROR",
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpClientError(
                _format_transport_error(exc, method, self.redactor),
                error_code="MCP_TRANSPORT_ERROR",
            ) from None
        except Exception as exc:  # pragma: no cover - defensive redaction barrier
            raise McpClientError(
                self.redactor.redact_text(f"Unexpected transport error calling '{method}': {exc}"),
                error_code="MCP_TRANSPORT_ERROR",
            ) from None

        if status < 200 or status >= 300:
            raise McpClientError(
                self.redactor.redact_text(f"Unexpected HTTP {status} from MCP endpoint for '{method}'"),
                error_code="MCP_HTTP_ERROR",
            )

        session_id = _lookup_header(resp_headers, "Mcp-Session-Id")
        if session_id and not _BAD_TOKEN_RE.search(session_id):
            self._session_id = session_id

        content_type = _lookup_header(resp_headers, "Content-Type")
        envelope = _parse_mcp_body(content_type, resp_body, self.redactor)
        if "error" in envelope:
            err = envelope["error"]
            msg = err.get("message", "RPC error") if isinstance(err, dict) else str(err)
            raise McpClientError(
                self.redactor.redact_text(f"RPC error in '{method}': {msg}"),
                error_code="MCP_RPC_ERROR",
            )
        if "id" in envelope and envelope["id"] != req_id:
            raise McpClientError(
                f"JSON-RPC id mismatch for '{method}': expected {req_id}, got {envelope['id']}",
                error_code="MCP_PROTOCOL_ERROR",
            )
        result = envelope.get("result")
        if not isinstance(result, dict):
            raise McpClientError(
                f"MCP '{method}' result must be an object",
                error_code="MCP_PROTOCOL_ERROR",
            )
        return result

    def initialize(self) -> dict[str, Any]:
        result = self._rpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "arc-orchestrator-a", "version": "0.1.0"},
            },
        )
        server_info = result.get("serverInfo")
        if isinstance(server_info, dict) and server_info.get("version"):
            self.server_version = str(server_info["version"])
        return result

    def list_tools(self) -> list[str]:
        result = self._rpc("tools/list", {})
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise McpClientError("tools/list missing 'tools' array", error_code="MCP_PROTOCOL_ERROR")
        names: list[str] = []
        for item in tools:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                names.append(item["name"])
        return names

    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolCallResult:
        result = self._rpc("tools/call", {"name": name, "arguments": arguments})
        is_error = bool(result.get("isError", False))
        content = result.get("content")
        text_parts: list[str] = []
        parsed_data: Any = result.get("structuredContent")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    txt = block.get("text")
                    if isinstance(txt, str):
                        text_parts.append(txt)
        combined_text = "\n".join(text_parts)
        if parsed_data is None and combined_text.strip().startswith(("{", "[")):
            try:
                parsed_data = json.loads(combined_text)
            except json.JSONDecodeError:
                parsed_data = None
        return ToolCallResult(
            text=combined_text,
            data=parsed_data,
            is_error=is_error,
            raw_result=result,
        )
