"""Offline unit tests for the drop-in ARC MCP proxy server (stdio + HTTP)."""

from __future__ import annotations

import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path

from orchestrator.src.mcp_client import ArcMcpClient
from orchestrator.src.mcp_proxy import (
    ArcMcpProxy,
    MACRO_TOOLS,
    build_http_server,
    serve_stdio,
)
from orchestrator.src.policy import ALLOWED_BASE_TOOLS
from orchestrator.src.telemetry import SecretRedactor


def _upstream_mock(*, include_shell: bool = False):
    calls: list[dict] = []
    tools = [{"name": n} for n in sorted(ALLOWED_BASE_TOOLS)]
    if include_shell:
        tools.append({"name": "android_shell_exec"})
    screen = (
        "--- window:1 type:SYSTEM pkg:com.android.systemui layer:1 focused:false ---\n"
        "node_001\tImageView\t-\tChatGPT notification:\t-\t0,0,10,10\ton,ena\n"
        "--- window:2 type:APPLICATION pkg:com.android.settings layer:0 focused:true ---\n"
        "node_010\tTextView\tSettings\t-\t-\t0,10,20,30\ton,ena\n"
    )

    def _transport(_url, _headers, payload, _timeout):
        calls.append(payload)
        method = payload.get("method")
        rpc_id = payload.get("id")
        if method == "initialize":
            res = {"protocolVersion": "2025-03-26", "serverInfo": {"version": "1.14.0"}}
        elif method == "tools/list":
            res = {"tools": tools}
        elif method == "tools/call":
            name = payload["params"]["name"]
            if name == "android_open_app":
                res = {"content": [{"type": "text", "text": "launched"}]}
            elif name == "android_wait_for_node":
                res = {
                    "content": [
                        {"type": "text", "text": json.dumps({"found": True, "node": {"node_id": "node_010", "text": "Settings"}})}
                    ]
                }
            elif name == "android_scroll_to_node":
                res = {"content": [{"type": "text", "text": "Scrolled to node 'node_010' (1 scroll(s))"}]}
            elif name == "android_get_screen_state":
                res = {"content": [{"type": "text", "text": screen}]}
            else:
                res = {"content": [{"type": "text", "text": "ok"}]}
        else:
            return 400, {}, "{}"
        return 200, {"Content-Type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rpc_id, "result": res})

    return _transport, calls


class McpProxyTests(unittest.TestCase):
    def test_tools_list_and_pre_network_shell_deny(self) -> None:
        transport, calls = _upstream_mock()
        secret = "tok-proxy-upstream-12345"
        red = SecretRedactor(extra_secrets=(secret,))
        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(url="http://127.0.0.1:8080/mcp", bearer_token=secret, transport=transport, redactor=red)
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf",
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
            )
            init = proxy.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "arc-orchestrator-proxy")
            listed = proxy.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            names = {t["name"] for t in listed["result"]["tools"]}
            self.assertEqual(names, set(ALLOWED_BASE_TOOLS) | set(MACRO_TOOLS))
            self.assertEqual(len(calls), 0)

            for bad in ("android_shell_exec", "android_send_intent"):
                resp = proxy.handle_request(
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": bad, "arguments": {}}}
                )
                self.assertTrue(resp["result"]["isError"])
                body = json.loads(resp["result"]["content"][0]["text"])
                self.assertEqual(body["error_code"], "TOOL_NOT_ALLOWED")
            self.assertEqual(len(calls), 0)

            # Sensitive click blocked by HITL gate even when proxied
            hitl = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "android_click_node", "arguments": {"by": "text", "value": "Submit"}},
                }
            )
            self.assertTrue(hitl["result"]["isError"])
            self.assertEqual(json.loads(hitl["result"]["content"][0]["text"])["error_code"], "HITL_REQUIRED")

    def test_macro_tools_and_stdio_loop(self) -> None:
        transport, _ = _upstream_mock(include_shell=True)
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / "wf"
            client = ArcMcpClient(url="http://127.0.0.1:8080/mcp", bearer_token="tok-stdio-998877", transport=transport)
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=wf_dir,
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
                strict_tool_check=True,
            )
            # Save valid workflow
            save_ok = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "arc_save_workflow",
                        "arguments": {
                            "spec": {
                                "name": "quick_ping",
                                "description": "Read screen once",
                                "risk_level": "read_only",
                                "params": {},
                                "steps": [
                                    {
                                        "step_id": "s1",
                                        "tool": "android_get_screen_state",
                                        "arguments": {"include_screenshot": False},
                                        "extract": "notifications",
                                    }
                                ],
                            }
                        },
                    },
                }
            )
            self.assertFalse(save_ok["result"]["isError"])

            # Health check exposes android_shell_exec cleanly without failing
            health = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "arc_health_check", "arguments": {}}}
            )
            hdata = json.loads(health["result"]["content"][0]["text"])
            self.assertEqual(hdata["status"], "warn")
            self.assertEqual(hdata["shell_tools_exposed"], ["android_shell_exec"])

            # List via stdio + notification + malformed JSON
            in_buf = io.StringIO(
                '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
                '{bad json\n'
                '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"arc_list_workflows","arguments":{}}}\n'
            )
            out_buf = io.StringIO()
            rc = serve_stdio(proxy, in_stream=in_buf, out_stream=out_buf)
            self.assertEqual(rc, 0)
            out_lines = [json.loads(line) for line in out_buf.getvalue().strip().splitlines()]
            self.assertEqual(len(out_lines), 2)
            self.assertEqual(out_lines[0]["error"]["code"], -32700)
            listed = json.loads(out_lines[1]["result"]["content"][0]["text"])
            self.assertEqual(listed["workflows"][0]["name"], "quick_ping")

    def test_http_proxy_auth_path_and_macro_call(self) -> None:
        transport, _ = _upstream_mock()
        proxy_tok = "tok-http-proxy-556677"
        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(url="http://127.0.0.1:8080/mcp", bearer_token="tok-up-112233", transport=transport)
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf",
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
            )
            server = build_http_server(proxy, host="127.0.0.1", port=0, bearer_token=proxy_tok)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8")
                conn.request("POST", "/mcp", body=body, headers={"Content-Type": "application/json"})
                r1 = conn.getresponse()
                r1.read()
                self.assertEqual(r1.status, 401)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                conn.request(
                    "POST",
                    "/wrong",
                    body=body,
                    headers={"Authorization": f"Bearer {proxy_tok}", "Content-Type": "application/json"},
                )
                r2 = conn.getresponse()
                r2.read()
                self.assertEqual(r2.status, 404)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                conn.request(
                    "POST",
                    "/mcp",
                    body=body,
                    headers={"Authorization": f"Bearer {proxy_tok}", "Content-Type": "application/json"},
                )
                r3 = conn.getresponse()
                data = json.loads(r3.read().decode("utf-8"))
                self.assertEqual(r3.status, 200)
                self.assertEqual(len(data["result"]["tools"]), 11)
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
