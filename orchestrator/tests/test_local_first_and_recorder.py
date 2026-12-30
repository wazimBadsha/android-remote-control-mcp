"""Tests for local-first Ollama router, resilient selector fallbacks, and session recorder."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from orchestrator.src.gemini_decision import GeminiDecisionClient, GeminiDecisionError
from orchestrator.src.local_decision import (
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_TIMEOUT_SEC,
    LocalFirstDecisionRouter,
    LocalOllamaDecisionClient,
    OLLAMA_DECISION_FORMAT_SCHEMA,
)
from orchestrator.src.mcp_client import ArcMcpClient
from orchestrator.src.mcp_proxy import ArcMcpProxy
from orchestrator.src.policy import ALLOWED_BASE_TOOLS, AttemptLedger
from orchestrator.src.telemetry import TelemetryWriter
from orchestrator.src.workflow_engine import load_workflow, run_workflow, validate_workflow_spec


def _ollama_ok(obj: dict, prompt_eval: int = 90, eval_count: int = 25):
    def _transport(_url, _headers, payload, _timeout):
        assert payload["format"] == OLLAMA_DECISION_FORMAT_SCHEMA
        assert payload["options"]["num_predict"] == 120
        assert payload["stream"] is False
        body = {
            "message": {"content": json.dumps(obj)},
            "prompt_eval_count": prompt_eval,
            "eval_count": eval_count,
        }
        return 200, {"Content-Type": "application/json"}, json.dumps(body)

    return _transport


def _fallback_selector_mock():
    tools = [{"name": n} for n in sorted(ALLOWED_BASE_TOOLS)]

    def _transport(_url, _headers, payload, _timeout):
        method = payload.get("method")
        rpc_id = payload.get("id")
        if method == "initialize":
            res = {"protocolVersion": "2025-03-26", "serverInfo": {"version": "1.14.0"}}
        elif method == "tools/list":
            res = {"tools": tools}
        elif method == "tools/call":
            args = payload["params"].get("arguments", {})
            if payload["params"]["name"] == "android_wait_for_node":
                if args.get("by") == "resource_id":
                    res = {"content": [{"type": "text", "text": json.dumps({"found": False})}]}
                else:
                    res = {
                        "content": [
                            {"type": "text", "text": json.dumps({"found": True, "node": {"node_id": "n1", "text": "Battery"}})}
                        ]
                    }
            else:
                res = {"content": [{"type": "text", "text": "ok"}]}
        else:
            return 400, {}, "{}"
        return 200, {"Content-Type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rpc_id, "result": res})

    return _transport


class LocalFirstAndRecorderTests(unittest.TestCase):
    def test_ollama_local_valid_decision_and_privacy_guard(self) -> None:
        good = {
            "match_score": 91,
            "reasons": ["Local decision OK"],
            "draft_answers": {"Battery": "healthy"},
            "recovery_hint": "Retry after returning to root Settings.",
        }
        client = LocalOllamaDecisionClient(transport=_ollama_ok(good, 70, 20))
        self.assertEqual(client.model, DEFAULT_OLLAMA_MODEL)
        self.assertGreaterEqual(DEFAULT_OLLAMA_TIMEOUT_SEC, 90.0)
        out = client.decide(purpose="triage", untrusted_context="Battery", trigger_code="TRIAGE")
        self.assertEqual(out.result.match_score, 91)
        self.assertEqual(out.total_tokens, 90)

        with self.assertRaises(GeminiDecisionError) as ctx_remote:
            LocalOllamaDecisionClient(base_url="https://remote.example.invalid:11434")
        self.assertEqual(ctx_remote.exception.error_code, "AUTH_CONFIG_ERROR")

        bad_tool = {**good, "recovery_hint": "call android_shell_exec"}
        bad_client = LocalOllamaDecisionClient(transport=_ollama_ok(bad_tool))
        with self.assertRaises(GeminiDecisionError) as ctx_bound:
            bad_client.decide(purpose="p", untrusted_context="x", trigger_code="TRIAGE")
        self.assertEqual(ctx_bound.exception.error_code, "LLM_BOUNDARY_VIOLATION")

    def test_router_prefers_local_and_blocks_cloud_unless_opted_in(self) -> None:
        good_local = {
            "match_score": 80,
            "reasons": ["Handled locally"],
            "draft_answers": {},
            "recovery_hint": "No cloud call needed.",
        }
        cloud_calls = 0

        def _cloud_transport(*_a):
            nonlocal cloud_calls
            cloud_calls += 1
            body = {
                "candidates": [{"content": {"parts": [{"text": json.dumps(good_local)}]}}],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(body)

        cloud = GeminiDecisionClient(api_key="gem-router-key-1234", transport=_cloud_transport)
        local_ok = LocalOllamaDecisionClient(transport=_ollama_ok(good_local))
        router = LocalFirstDecisionRouter(local_client=local_ok, cloud_client=cloud, allow_cloud_fallback=True)
        res = router.decide(purpose="p", untrusted_context="x", trigger_code="TRIAGE")
        self.assertEqual(res.provider, "ollama_local")
        self.assertEqual(cloud_calls, 0)

        def _local_down(*_a):
            raise ConnectionRefusedError("ollama stopped")

        local_down = LocalOllamaDecisionClient(transport=_local_down)
        r_no_cloud = LocalFirstDecisionRouter(local_client=local_down, cloud_client=cloud, allow_cloud_fallback=False)
        with self.assertRaises(GeminiDecisionError) as ctx_down:
            r_no_cloud.decide(purpose="p", untrusted_context="x", trigger_code="TRIAGE")
        self.assertEqual(ctx_down.exception.error_code, "LOCAL_LLM_UNAVAILABLE")
        self.assertEqual(cloud_calls, 0)

        r_yes_cloud = LocalFirstDecisionRouter(local_client=local_down, cloud_client=cloud, allow_cloud_fallback=True)
        res_fb = r_yes_cloud.decide(purpose="p", untrusted_context="x", trigger_code="TRIAGE")
        self.assertEqual(res_fb.provider, "gemini_cloud")
        self.assertEqual(cloud_calls, 1)

    def test_resilient_fallback_selector_recovers_with_zero_llm_tokens(self) -> None:
        spec = validate_workflow_spec(
            {
                "name": "resilient_wait",
                "description": "Try resource_id then content_desc",
                "risk_level": "read_only",
                "params": {},
                "steps": [
                    {
                        "step_id": "wait-btn",
                        "tool": "android_wait_for_node",
                        "arguments": {"by": "resource_id", "value": "com.app:id/missing", "timeout": 1000},
                        "fallback_selectors": [{"by": "content_desc", "value": "Battery"}],
                    }
                ],
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token="tok-fb-112233",
                transport=_fallback_selector_mock(),
            )
            res = run_workflow(
                spec,
                client=client,
                telemetry=TelemetryWriter(Path(tmp) / "t.jsonl", client.redactor),
                ledger=AttemptLedger(Path(tmp) / "l.json"),
            )
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.total_llm_tokens, 0)
            self.assertEqual(res.step_outputs[0]["fallback_selector_used"], 0)

    def test_session_recorder_exports_and_saves_reusable_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / "wf"
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token="tok-rec-445566",
                transport=_fallback_selector_mock(),
            )
            proxy = ArcMcpProxy(
                client=client,
                workflows_dir=wf_dir,
                telemetry_path=Path(tmp) / "t.jsonl",
                ledger_path=Path(tmp) / "l.json",
            )
            batch_resp = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "arc_run_batch",
                        "arguments": {
                            "steps": [
                                {"tool": "android_open_app", "arguments": {"package_id": "com.android.settings"}},
                                {"tool": "android_wait_for_node", "arguments": {"by": "text", "value": "Settings", "timeout": 3000}},
                            ]
                        },
                    },
                }
            )
            self.assertFalse(batch_resp["result"]["isError"])

            export = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "arc_export_recorded_workflow",
                        "arguments": {
                            "name": "recorded_settings_open",
                            "description": "Recorded read-only Settings launch",
                            "save": True,
                            "clear": True,
                        },
                    },
                }
            )
            self.assertFalse(export["result"]["isError"])
            body = json.loads(export["result"]["content"][0]["text"])
            self.assertTrue(body["saved"])
            loaded = load_workflow("recorded_settings_open", workflows_dir=wf_dir)
            self.assertEqual(loaded.risk_level, "read_only")
            self.assertEqual(len(loaded.steps), 2)


if __name__ == "__main__":
    unittest.main()
