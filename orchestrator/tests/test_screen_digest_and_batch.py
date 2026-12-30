"""Unit tests for deterministic UI screen digest/diff and arc_run_batch."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from orchestrator.src.mcp_client import ArcMcpClient
from orchestrator.src.mcp_proxy import ArcMcpProxy
from orchestrator.src.policy import ALLOWED_BASE_TOOLS
from orchestrator.src.screen_digest import diff_screen_states, digest_screen_state
from orchestrator.src.telemetry import SecretRedactor


def _build_bloated_screen(
    *,
    extra_item: bool = False,
    changed_label: str = "Battery",
    include_pwd: bool = False,
) -> str:
    lines = [
        "note:flags: on=onscreen off=offscreen clk=clickable lclk=longClickable foc=focusable scr=scrollable edt=editable ena=enabled pwd=password",
        "--- window:1 type:SYSTEM pkg:com.android.systemui title:unknown layer:1 focused:false ---",
        "node_s1\tTextView\t5:40\t-\t-\t47,40,118,79\ton,ena",
        "node_s2\tImageView\t-\tNoise notification:\t-\t123,1,172,118\ton,ena",
        "--- window:2 type:APPLICATION pkg:com.android.settings title:Settings layer:0 focused:true ---",
    ]
    for i in range(60):
        lines.append(
            f"node_w{i:03d}\tandroid.widget.FrameLayout\t-\t-\tcom.android.settings:id/wrapper_{i}\t0,{i*20},1080,{i*20+20}\ton,ena"
        )
    lines.extend(
        [
            "node_a1\tandroid.widget.TextView\tSettings\t-\tcom.android.settings:id/header\t40,150,400,220\ton,ena",
            f"node_a2\tandroid.widget.LinearLayout\t{changed_label}\t-\tcom.android.settings:id/row_battery\t40,300,1000,420\ton,clk,foc,ena",
            "node_a3\tandroid.widget.Button\tSearch\tSearch settings\tcom.android.settings:id/search\t880,150,1040,220\ton,clk,foc,ena",
        ]
    )
    if include_pwd:
        lines.append(
            "node_a4\tandroid.widget.EditText\tsuper-secret-pwd\t-\tcom.android.settings:id/pw\t40,500,900,580\ton,edt,ena,pwd"
        )
    else:
        lines.append(
            "node_a4\tandroid.widget.Switch\tWi-Fi\tToggle Wi-Fi\tcom.android.settings:id/wifi_switch\t40,500,900,580\ton,clk,ena"
        )
    if extra_item:
        lines.append(
            "node_a5\tandroid.widget.TextView\tCharging rapidly\t-\tcom.android.settings:id/status\t40,420,800,480\ton,ena"
        )
    return "\n".join(lines)


def _batch_mock_transport():
    calls: list[dict] = []
    screen_count = 0
    tools = [{"name": n} for n in sorted(ALLOWED_BASE_TOOLS)]

    def _transport(_url, _headers, payload, _timeout):
        nonlocal screen_count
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
                res = {"content": [{"type": "text", "text": "Application launched successfully."}]}
            elif name == "android_wait_for_node":
                val = payload["params"]["arguments"]["value"]
                if val == "NonExistent":
                    res = {"content": [{"type": "text", "text": json.dumps({"found": False})}]}
                else:
                    res = {
                        "content": [
                            {"type": "text", "text": json.dumps({"found": True, "node": {"node_id": "node_a1", "text": val}})}
                        ]
                    }
            elif name == "android_get_screen_state":
                screen_count += 1
                if screen_count == 1:
                    res = {"content": [{"type": "text", "text": _build_bloated_screen(extra_item=False, changed_label="Battery")}]}
                else:
                    res = {"content": [{"type": "text", "text": _build_bloated_screen(extra_item=True, changed_label="Battery (94%)")}]}
            else:
                res = {"content": [{"type": "text", "text": "ok"}]}
        else:
            return 400, {}, "{}"
        return 200, {"Content-Type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rpc_id, "result": res})

    return _transport, calls


class ScreenDigestAndBatchTests(unittest.TestCase):
    def test_screen_digest_prunes_at_least_70_percent_and_scrubs_pwd(self) -> None:
        raw = _build_bloated_screen(include_pwd=True)
        digest = digest_screen_state(raw, max_nodes=40)
        self.assertEqual(digest["mode"], "digest")
        self.assertEqual(digest["focused_package"], "com.android.settings")
        self.assertEqual(digest["kept_nodes"], 4)
        self.assertGreaterEqual(digest["reduction_pct"], 70.0)
        serialized = json.dumps(digest)
        self.assertNotIn("super-secret-pwd", serialized)
        self.assertIn("[REDACTED_PWD]", serialized)
        self.assertNotIn("wrapper_0", serialized)

    def test_screen_diff_detects_added_removed_modified_and_noop(self) -> None:
        s1 = _build_bloated_screen(extra_item=False, changed_label="Battery")
        same = diff_screen_states(s1, s1)
        self.assertFalse(same["changed"])
        self.assertEqual(same["added"], [])
        self.assertEqual(same["removed"], [])
        self.assertEqual(same["modified"], [])
        self.assertEqual(same["unchanged_count"], 4)

        s2 = _build_bloated_screen(extra_item=True, changed_label="Battery (94%)")
        diff = diff_screen_states(s1, s2)
        self.assertTrue(diff["changed"])
        self.assertEqual(len(diff["added"]), 1)
        self.assertEqual(diff["added"][0]["id"], "node_a5")
        self.assertEqual(len(diff["modified"]), 1)
        self.assertEqual(diff["modified"][0]["id"], "node_a2")
        self.assertEqual(diff["modified"][0]["changes"]["text"], "Battery (94%)")
        self.assertEqual(diff["removed"], [])

    def test_arc_run_batch_executes_compact_digest_then_diff_with_zero_tokens(self) -> None:
        transport, calls = _batch_mock_transport()
        secret = "tok-batch-11223344"
        red = SecretRedactor(extra_secrets=(secret,))
        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token=secret,
                transport=transport,
                redactor=red,
            )
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf",
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
            )
            resp = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "arc_run_batch",
                        "arguments": {
                            "compact_screen": True,
                            "steps": [
                                {"tool": "android_open_app", "arguments": {"package_id": "com.android.settings"}},
                                {"tool": "android_wait_for_node", "arguments": {"by": "text", "value": "Settings", "timeout": 5000}},
                                {"tool": "android_get_screen_state", "arguments": {"include_screenshot": False}},
                                {"tool": "android_get_screen_state", "arguments": {"include_screenshot": False}},
                            ],
                        },
                    },
                }
            )
            self.assertFalse(resp["result"]["isError"])
            body = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(body["status"], "ok")
            self.assertEqual(body["steps_executed"], 4)
            self.assertEqual(body["total_llm_tokens"], 0)
            self.assertEqual(body["results"][2]["screen"]["mode"], "digest")
            self.assertEqual(body["results"][3]["screen"]["mode"], "diff")
            self.assertTrue(body["results"][3]["screen"]["changed"])
            self.assertNotIn("super-secret-pwd", json.dumps(body))
            self.assertNotIn(secret, json.dumps(body))
            self.assertGreater(len(calls), 0)

    def test_arc_run_batch_blocks_shell_pre_network_and_halts_on_mid_error(self) -> None:
        transport, calls = _batch_mock_transport()
        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token="tok-batch-guard-5566",
                transport=transport,
            )
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf",
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
            )
            # Shell in step 2 rejects ENTIRE batch BEFORE step 1 runs
            bad = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "arc_run_batch",
                        "arguments": {
                            "steps": [
                                {"tool": "android_open_app", "arguments": {"package_id": "com.android.settings"}},
                                {"tool": "android_shell_exec", "arguments": {"command": "id"}},
                            ]
                        },
                    },
                }
            )
            self.assertTrue(bad["result"]["isError"])
            self.assertEqual(json.loads(bad["result"]["content"][0]["text"])["error_code"], "TOOL_NOT_ALLOWED")
            self.assertEqual(len(calls), 0)

            # Empty or >8 steps rejected
            for bad_steps in ([], [{"tool": "android_get_screen_state", "arguments": {}}] * 9):
                sz = proxy.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "arc_run_batch", "arguments": {"steps": bad_steps}},
                    }
                )
                self.assertTrue(sz["result"]["isError"])
                self.assertEqual(json.loads(sz["result"]["content"][0]["text"])["error_code"], "INVALID_PARAMS")

            # Mid-batch MISSING_NODE halts immediately when stop_on_error=True
            mid = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "arc_run_batch",
                        "arguments": {
                            "stop_on_error": True,
                            "steps": [
                                {"tool": "android_open_app", "arguments": {"package_id": "com.android.settings"}},
                                {"tool": "android_wait_for_node", "arguments": {"by": "text", "value": "NonExistent", "timeout": 1000}},
                                {"tool": "android_get_screen_state", "arguments": {"include_screenshot": False}},
                            ],
                        },
                    },
                }
            )
            self.assertTrue(mid["result"]["isError"])
            mid_body = json.loads(mid["result"]["content"][0]["text"])
            self.assertEqual(mid_body["status"], "halted")
            self.assertEqual(mid_body["error_code"], "MISSING_NODE")
            self.assertEqual(mid_body["steps_executed"], 2)

    def test_screen_cache_hit_ttl_expiry_and_mutation_invalidation(self) -> None:
        transport, calls = _batch_mock_transport()
        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token="tok-cache-ttl-1111",
                transport=transport,
            )
            with self.assertRaises(ValueError):
                ArcMcpProxy(client=client, screen_cache_ttl_ms=-1)
            with self.assertRaises(ValueError):
                ArcMcpProxy(client=client, screen_cache_ttl_ms=True)  # type: ignore[arg-type]

            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf",
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
                screen_cache_ttl_ms=250,
            )

            def _get_screen_calls() -> int:
                return sum(
                    1
                    for c in calls
                    if c.get("method") == "tools/call" and c["params"]["name"] == "android_get_screen_state"
                )

            # Call 1 (miss) + Call 2 (hit within TTL)
            r1 = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {"include_screenshot": False}}}
            )
            r2 = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {}}}
            )
            self.assertFalse(r1["result"]["isError"])
            self.assertFalse(r2["result"]["isError"])
            self.assertEqual(r1["result"]["content"][0]["text"], r2["result"]["content"][0]["text"])
            self.assertEqual(_get_screen_calls(), 1)
            self.assertEqual(proxy._screen_cache_hits, 1)
            self.assertEqual(proxy._screen_cache_misses, 1)

            # Different arguments miss cache
            proxy.handle_request(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {"include_offscreen": True}}}
            )
            self.assertEqual(_get_screen_calls(), 2)

            # Mutating tool immediately invalidates cache
            proxy.handle_request(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "android_click_node", "arguments": {"node_id": "node_a2"}}}
            )
            self.assertEqual(len(proxy._screen_cache), 0)
            proxy.handle_request(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {"include_screenshot": False}}}
            )
            self.assertEqual(_get_screen_calls(), 3)

            # Wait past TTL -> expires and refetches
            time.sleep(0.30)
            proxy.handle_request(
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {"include_screenshot": False}}}
            )
            self.assertEqual(_get_screen_calls(), 4)

    def test_screen_cache_disabled_with_zero_ttl_and_never_caches_unsafe_or_error(self) -> None:
        tools = [{"name": n} for n in sorted(ALLOWED_BASE_TOOLS)]
        mode = {"kind": "truncated"}
        screen_calls = 0

        def _unsafe_transport(_url, _headers, payload, _timeout):
            nonlocal screen_calls
            method = payload.get("method")
            rpc_id = payload.get("id")
            if method == "initialize":
                res = {"protocolVersion": "2025-03-26", "serverInfo": {"version": "1.14.0"}}
            elif method == "tools/list":
                res = {"tools": tools}
            elif method == "tools/call" and payload["params"]["name"] == "android_get_screen_state":
                screen_calls += 1
                if mode["kind"] == "truncated":
                    res = {"content": [{"type": "text", "text": "node_a1\tTextView\tHello\t-\t-\t0,0,10,10\ton,ena\n...truncated"}]}
                elif mode["kind"] == "login":
                    res = {"content": [{"type": "text", "text": _build_bloated_screen(include_pwd=True)}]}
                elif mode["kind"] == "error":
                    res = {"isError": True, "content": [{"type": "text", "text": "bridge error"}]}
                else:
                    res = {"content": [{"type": "text", "text": _build_bloated_screen()}]}
            else:
                res = {"content": [{"type": "text", "text": "ok"}]}
            return 200, {"Content-Type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rpc_id, "result": res})

        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token="tok-unsafe-cache-2222",
                transport=_unsafe_transport,
            )
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf",
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
                screen_cache_ttl_ms=5000,
            )

            for kind, expected_code in (("truncated", "TRUNCATED_SCREEN"), ("login", "LOGIN_REQUIRED")):
                mode["kind"] = kind
                resp = proxy.handle_request(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {}}}
                )
                self.assertTrue(resp["result"]["isError"])
                self.assertEqual(json.loads(resp["result"]["content"][0]["text"])["error_code"], expected_code)
                self.assertEqual(len(proxy._screen_cache), 0)
                self.assertIsNone(proxy._last_screen_text)

            mode["kind"] = "error"
            err_resp = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {}}}
            )
            self.assertTrue(err_resp["result"]["isError"])
            self.assertEqual(len(proxy._screen_cache), 0)
            self.assertIsNone(proxy._last_screen_text)

            # TTL=0 disables caching completely
            mode["kind"] = "ok"
            no_cache_proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf2",
                telemetry_path=Path(tmp) / "t2.jsonl",
                ledger_path=Path(tmp) / "l2.json",
                screen_cache_ttl_ms=0,
            )
            before = screen_calls
            no_cache_proxy.handle_request(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {}}}
            )
            no_cache_proxy.handle_request(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "android_get_screen_state", "arguments": {}}}
            )
            self.assertEqual(screen_calls - before, 2)

    def test_arc_screen_diff_baseline_cache_hit_and_post_mutation_delta(self) -> None:
        transport, calls = _batch_mock_transport()
        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token="tok-diff-3333",
                transport=transport,
            )
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=Path(tmp) / "wf",
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
                screen_cache_ttl_ms=5000,
            )

            def _get_screen_calls() -> int:
                return sum(
                    1
                    for c in calls
                    if c.get("method") == "tools/call" and c["params"]["name"] == "android_get_screen_state"
                )

            # 1. Baseline call (cache miss -> fetches screen 1)
            r1 = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "arc_screen_diff", "arguments": {}}}
            )
            self.assertFalse(r1["result"]["isError"])
            b1 = json.loads(r1["result"]["content"][0]["text"])
            self.assertTrue(b1["baseline"])
            self.assertFalse(b1["changed"])
            self.assertFalse(b1["cache_hit"])
            self.assertEqual(b1["llm_tokens"], 0)
            self.assertEqual(b1["mode"], "digest")
            self.assertEqual(_get_screen_calls(), 1)

            # 2. Immediate second call (cache hit -> 0 extra upstream round-trips)
            r2 = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "arc_screen_diff", "arguments": {}}}
            )
            b2 = json.loads(r2["result"]["content"][0]["text"])
            self.assertFalse(b2["baseline"])
            self.assertFalse(b2["changed"])
            self.assertTrue(b2["cache_hit"])
            self.assertEqual(b2["screen_hash"], b1["screen_hash"])
            self.assertEqual(b2["added"], [])
            self.assertEqual(b2["removed"], [])
            self.assertEqual(b2["modified"], [])
            self.assertEqual(b2["llm_tokens"], 0)
            self.assertEqual(_get_screen_calls(), 1)

            # 3. Mutate -> invalidates cache (keeps baseline _last_screen_text) -> diff shows delta
            proxy.handle_request(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "android_click_node", "arguments": {"node_id": "node_a2"}}}
            )
            r3 = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "arc_screen_diff", "arguments": {}}}
            )
            b3 = json.loads(r3["result"]["content"][0]["text"])
            self.assertFalse(b3["baseline"])
            self.assertTrue(b3["changed"])
            self.assertFalse(b3["cache_hit"])
            self.assertEqual(b3["prev_hash"], b1["screen_hash"])
            self.assertEqual(b3["screen_hash"], b3["curr_hash"])
            self.assertEqual(len(b3["added"]), 1)
            self.assertEqual(len(b3["modified"]), 1)
            self.assertGreaterEqual(b3["reduction_pct"], 0.0)
            self.assertEqual(b3["llm_tokens"], 0)
            self.assertEqual(_get_screen_calls(), 2)

            # 4. Health check surfaces cache counters
            health = proxy.handle_request(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "arc_health_check", "arguments": {}}}
            )
            hdata = json.loads(health["result"]["content"][0]["text"])
            self.assertEqual(hdata["screen_cache_ttl_ms"], 5000)
            self.assertEqual(hdata["screen_cache_hits"], 1)
            self.assertEqual(hdata["screen_cache_misses"], 2)


if __name__ == "__main__":
    unittest.main()
