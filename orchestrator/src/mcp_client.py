"""Streamable HTTP POST /mcp client (stdlib-only) with env-var auth and redaction."""

from __future__ import annotations

import http.client
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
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


_NON_SIDE_EFFECT_METHODS = frozenset({"initialize", "tools/list"})
_NON_SIDE_EFFECT_TOOLS = frozenset({"android_get_screen_state", "android_wait_for_node"})
_STALE_CONN_EXCEPTIONS = (
    http.client.RemoteDisconnected,
    http.client.CannotSendRequest,
    http.client.ResponseNotReady,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    ssl.SSLEOFError,
)


def _is_non_side_effect_rpc(method: str, params: dict[str, Any] | None) -> bool:
    """Return True only for read-only MCP calls safe to retry once on stale keep-alive EOF."""
    if method in _NON_SIDE_EFFECT_METHODS:
        return True
    if method == "tools/call" and isinstance(params, dict):
        name = str(params.get("name", ""))
        if name in _NON_SIDE_EFFECT_TOOLS or any(
            name.endswith(f"_{base}") for base in _NON_SIDE_EFFECT_TOOLS
        ):
            return True
    return False


def _build_https_context() -> ssl.SSLContext:
    """Build strict stdlib TLS 1.2+ context with HTTP/1.1 ALPN."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    return ctx


class _KeepAliveHttpTransport:
    """Persistent HTTP/1.1 keep-alive transport with strict TLS 1.2+ ALPN and 3xx block."""

    def __init__(self, url: str, timeout_sec: float = DEFAULT_TIMEOUT_SEC) -> None:
        parsed = urllib.parse.urlparse(url)
        self._scheme = parsed.scheme
        self._host = parsed.hostname or ""
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        path = parsed.path or "/mcp"
        self._target = f"{path}?{parsed.query}" if parsed.query else path
        self._timeout_sec = float(timeout_sec)
        self._ssl_context = _build_https_context() if self._scheme == "https" else None
        self._conn: http.client.HTTPConnection | None = None
        self.connection_opens = 0
        self.reused_requests = 0

    def _get_conn(self) -> tuple[http.client.HTTPConnection, bool]:
        if self._conn is not None:
            return self._conn, True
        if self._scheme == "https":
            self._conn = http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=self._timeout_sec,
                context=self._ssl_context,
            )
        else:
            self._conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=self._timeout_sec,
            )
        self.connection_opens += 1
        return self._conn, False

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def __call__(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_sec: float,
    ) -> tuple[int, Mapping[str, str], str]:
        return self.request(url, headers, payload, timeout_sec, allow_retry=False)

    def request(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_sec: float,
        *,
        allow_retry: bool,
    ) -> tuple[int, Mapping[str, str], str]:
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req_headers = dict(headers)
        req_headers.setdefault("Connection", "keep-alive")
        req_headers["Content-Length"] = str(len(body_bytes))

        max_attempts = 2 if allow_retry else 1
        for attempt in range(max_attempts):
            conn, reused = self._get_conn()
            if reused:
                self.reused_requests += 1
            conn.timeout = float(timeout_sec)
            try:
                conn.request("POST", self._target, body=body_bytes, headers=req_headers)
                resp = conn.getresponse()
                status = int(resp.status)
                resp_headers = {k: v for k, v in resp.getheaders()}
                resp_body = resp.read().decode("utf-8", errors="replace")
                will_close = bool(resp.will_close)
            except _STALE_CONN_EXCEPTIONS:
                self.close()
                if reused and allow_retry and attempt == 0:
                    continue
                raise
            except Exception:
                self.close()
                raise

            if 300 <= status < 400:
                self.close()
                raise McpClientError(
                    f"Refusing HTTP {status} redirect to prevent credential leakage",
                    error_code="MCP_REDIRECT_BLOCKED",
                )

            conn_hdr = _lookup_header(resp_headers, "Connection").lower()
            if will_close or "close" in conn_hdr:
                self.close()
            return status, resp_headers, resp_body

        raise McpClientError("Exhausted stale keep-alive retry", error_code="MCP_TRANSPORT_ERROR")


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
        msg = getattr(exc, "verify_message", None) or str(exc)
        detail = f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
    return redactor.redact_text(f"Transport failure calling '{method}': {detail}")[:400]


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
        self._keep_alive: _KeepAliveHttpTransport | None = (
            _KeepAliveHttpTransport(self.url, timeout_sec=timeout_sec)
            if transport is None
            else None
        )
        self._transport: TransportFn = transport if transport is not None else self._keep_alive
        self._is_mock = transport is not None
        self.target_kind = classify_target_kind(self.url, is_mock=self._is_mock)
        self.timeout_sec = float(timeout_sec)
        self.redactor = redactor or SecretRedactor.from_env(extra_secrets=(self._bearer_token,))
        self._next_id = 1
        self._session_id: str | None = None
        self.server_version: str = "unknown"

    def close(self) -> None:
        if self._keep_alive is not None:
            self._keep_alive.close()

    def __enter__(self) -> "ArcMcpClient":
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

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
            if self._keep_alive is not None:
                status, resp_headers, resp_body = self._keep_alive.request(
                    self.url,
                    self._build_headers(),
                    payload,
                    self.timeout_sec,
                    allow_retry=_is_non_side_effect_rpc(method, params),
                )
            else:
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
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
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
