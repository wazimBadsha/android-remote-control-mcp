"""Unit tests for the declarative 0-token workflow engine and built-in workflows."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from orchestrator.src.mcp_client import ArcMcpClient
from orchestrator.src.policy import ALLOWED_BASE_TOOLS, AttemptLedger, PolicyViolation
from orchestrator.src.telemetry import SecretRedactor, TelemetryWriter
from orchestrator.src.workflow_engine import (
    DEFAULT_WORKFLOWS_DIR,
    extract_status_bar_notifications,
    list_workflows,
    load_workflow,
    run_workflow,
    save_workflow,
    validate_workflow_spec,
)


_MOCK_STATUS_SCREEN = (
    "note:flags: on=onscreen off=offscreen clk=clickable lclk=longClickable "
    "foc=focusable scr=scrollable edt=editable ena=enabled pwd=password\n"
    "--- window:138 type:SYSTEM pkg:com.android.systemui title:unknown layer:1 focused:false ---\n"
    "node_001\tImageView\t-\tChatGPT notification:\t-\t123,1,172,118\ton,ena\n"
    "node_002\tImageView\t-\tGoogle notification:\t-\t172,1,221,118\ton,ena\n"
    "node_003\tImageView\t-\tSlack notification:\t-\t221,1,270,118\ton,ena\n"
    "--- window:437 type:APPLICATION pkg:com.android.settings title:Settings layer:0 focused:true ---\n"
    "node_010\tTextView\tSettings\t-\t-\t40,200,400,260\ton,ena\n"
    "node_011\tTextView\tBattery\t-\t-\t40,500,400,560\toff,ena\n"
)


def _workflow_mock_transport():
    tools = [{"name": n} for n in sorted(ALLOWED_BASE_TOOLS)]

    def _transport(_url, _headers, payload, _timeout):
        method = payload.get("method")
        rpc_id = payload.get("id")
        if method == "initialize":
            result = {"protocolVersion": "2025-03-26", "serverInfo": {"version": "1.14.0"}}
        elif method == "tools/list":
            result = {"tools": tools}
        elif method == "tools/call":
            params = payload.get("params", {})
            name = params.get("name")
            if name == "android_open_app":
                result = {"content": [{"type": "text", "text": "Application launched successfully."}]}
            elif name == "android_wait_for_node":
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "found": True,
                                    "elapsedMs": 100,
                                    "attempts": 1,
                                    "node": {"node_id": "node_010", "text": "Settings"},
                                }
                            ),
                        }
                    ]
                }
            elif name == "android_scroll_to_node":
                result = {"content": [{"type": "text", "text": "Scrolled to node 'node_011' (1 scroll(s))"}]}
            elif name == "android_click_node":
                result = {"content": [{"type": "text", "text": "Click performed on node 'Search'"}]}
            elif name == "android_type_replace_text":
                result = {"content": [{"type": "text", "text": "Replaced 6 characters with 5 characters."}]}
            elif name == "android_get_screen_state":
                result = {"content": [{"type": "text", "text": _MOCK_STATUS_SCREEN}]}
            else:
                result = {"isError": True, "content": [{"type": "text", "text": f"Unexpected tool {name}"}]}
        else:
            return 400, {"Content-Type": "application/json"}, json.dumps({"error": {"message": "bad method"}})
        return 200, {"Content-Type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rpc_id, "result": result})

    return _transport


class WorkflowEngineTests(unittest.TestCase):
    def test_builtin_catalog_loads_all_four_workflows(self) -> None:
        catalog = list_workflows(DEFAULT_WORKFLOWS_DIR)
        names = {item["name"] for item in catalog}
        self.assertEqual(
            names,
            {
                "settings_battery_check",
                "device_status_snapshot",
                "triage_notifications",
                "open_and_search_app",
            },
        )
        self.assertEqual(load_workflow("open_and_search_app").risk_level, "side_effect")
        self.assertEqual(load_workflow("triage_notifications").risk_level, "read_only")

    def test_rejects_shell_disallowed_tool_read_only_mutation_and_path_traversal(self) -> None:
        shell_wf = {
            "name": "bad_shell",
            "description": "Tries to call shell",
            "risk_level": "read_only",
            "params": {},
            "steps": [{"step_id": "s1", "tool": "android_shell_exec", "arguments": {}}],
        }
        with self.assertRaises(PolicyViolation) as ctx1:
            validate_workflow_spec(shell_wf)
        self.assertEqual(ctx1.exception.error_code, "TOOL_NOT_ALLOWED")

        notif_wf = {
            "name": "bad_unlisted",
            "description": "Uses unlisted notification tool",
            "risk_level": "read_only",
            "params": {},
            "steps": [{"step_id": "s1", "tool": "android_notification_list", "arguments": {}}],
        }
        with self.assertRaises(PolicyViolation) as ctx2:
            validate_workflow_spec(notif_wf)
        self.assertEqual(ctx2.exception.error_code, "TOOL_NOT_ALLOWED")

        readonly_click = {
            "name": "bad_readonly",
            "description": "Click inside read_only workflow",
            "risk_level": "read_only",
            "params": {},
            "steps": [{"step_id": "s1", "tool": "android_click_node", "arguments": {"node_id": "n1"}}],
        }
        with self.assertRaises(PolicyViolation) as ctx3:
            validate_workflow_spec(readonly_click)
        self.assertEqual(ctx3.exception.error_code, "SIDE_EFFECT_NOT_ALLOWED")

        bad_hook = {
            "name": "bad_hook",
            "description": "Unsafe decision hook text",
            "risk_level": "read_only",
            "params": {},
            "steps": [
                {
                    "step_id": "s1",
                    "tool": "android_get_screen_state",
                    "arguments": {"include_screenshot": False},
                }
            ],
            "decision_hook": {
                "enabled": True,
                "purpose": "Run android_shell_exec on error",
                "trigger_on": ["MISSING_NODE"],
                "max_escalations": 1,
            },
        }
        with self.assertRaises(PolicyViolation) as ctx4:
            validate_workflow_spec(bad_hook)
        self.assertEqual(ctx4.exception.error_code, "INVALID_WORKFLOW")

        with tempfile.TemporaryDirectory() as tmp:
            for bad_name in ("../escape", "sub/name", "a\\b", "UPPER", "bad.json"):
                with self.assertRaises(PolicyViolation):
                    save_workflow(
                        {
                            "name": bad_name,
                            "description": "traversal",
                            "risk_level": "read_only",
                            "params": {},
                            "steps": [
                                {
                                    "step_id": "s1",
                                    "tool": "android_get_screen_state",
                                    "arguments": {"include_screenshot": False},
                                }
                            ],
                        },
                        workflows_dir=tmp,
                    )

            valid_path = save_workflow(
                {
                    "name": "custom_check",
                    "description": "Valid saved read-only workflow",
                    "risk_level": "read_only",
                    "params": {},
                    "steps": [
                        {
                            "step_id": "s1",
                            "tool": "android_get_screen_state",
                            "arguments": {"include_screenshot": False},
                        }
                    ],
                },
                workflows_dir=tmp,
            )
            self.assertTrue(valid_path.exists())
            self.assertEqual(load_workflow("custom_check", workflows_dir=tmp).name, "custom_check")

    def test_param_substitution_and_unknown_or_missing_errors(self) -> None:
        bad_ref = {
            "name": "bad_ref",
            "description": "Unknown placeholder",
            "risk_level": "read_only",
            "params": {},
            "steps": [
                {
                    "step_id": "s1",
                    "tool": "android_open_app",
                    "arguments": {"package_id": "{{undeclared}}"},
                }
            ],
        }
        with self.assertRaises(PolicyViolation) as ctx1:
            validate_workflow_spec(bad_ref)
        self.assertEqual(ctx1.exception.error_code, "UNKNOWN_PARAM")

        with tempfile.TemporaryDirectory() as tmp:
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token="tok-wf-111222",
                transport=_workflow_mock_transport(),
            )
            with self.assertRaises(PolicyViolation) as ctx2:
                run_workflow(
                    "open_and_search_app",
                    {"package_name": "com.android.settings"},
                    client=client,
                    allow_side_effects=True,
                    telemetry=TelemetryWriter(Path(tmp) / "t.jsonl", client.redactor),
                    ledger=AttemptLedger(Path(tmp) / "l.json"),
                )
            self.assertEqual(ctx2.exception.error_code, "MISSING_PARAM")

    def test_extract_notifications_with_filter(self) -> None:
        all_items = extract_status_bar_notifications(_MOCK_STATUS_SCREEN)
        self.assertEqual(all_items["apps"], ["ChatGPT", "Google", "Slack"])
        filtered = extract_status_bar_notifications(_MOCK_STATUS_SCREEN, keyword="goo")
        self.assertEqual(filtered["apps"], ["Google"])
        self.assertEqual(filtered["count"], 1)

    def test_mock_execution_of_all_four_workflows_and_side_effect_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            secret = "tok-wf-run-998877"
            redactor = SecretRedactor(extra_secrets=(secret,))
            client = ArcMcpClient(
                url="http://127.0.0.1:8080/mcp",
                bearer_token=secret,
                transport=_workflow_mock_transport(),
                redactor=redactor,
            )

            # 1. settings_battery_check
            r1 = run_workflow(
                "settings_battery_check",
                client=client,
                telemetry=TelemetryWriter(Path(tmp) / "r1.jsonl", redactor),
                ledger=AttemptLedger(Path(tmp) / "l1.json"),
            )
            self.assertEqual(r1.status, "ok")
            self.assertEqual(r1.steps_executed, 6)
            self.assertEqual(r1.total_llm_tokens, 0)
            self.assertEqual(r1.extracted["screen_summary"]["focused_package"], "com.android.settings")

            # 2. device_status_snapshot
            r2 = run_workflow(
                "device_status_snapshot",
                client=client,
                telemetry=TelemetryWriter(Path(tmp) / "r2.jsonl", redactor),
                ledger=AttemptLedger(Path(tmp) / "l2.json"),
            )
            self.assertEqual(r2.status, "ok")
            self.assertEqual(r2.steps_executed, 3)
            self.assertEqual(r2.extracted["notifications"]["count"], 3)
            self.assertEqual(r2.total_llm_tokens, 0)

            # 3. triage_notifications with keyword filter
            r3 = run_workflow(
                "triage_notifications",
                {"filter": "chat"},
                client=client,
                telemetry=TelemetryWriter(Path(tmp) / "r3.jsonl", redactor),
                ledger=AttemptLedger(Path(tmp) / "l3.json"),
            )
            self.assertEqual(r3.status, "ok")
            self.assertEqual(r3.extracted["notifications"]["apps"], ["ChatGPT"])
            self.assertEqual(r3.total_llm_tokens, 0)

            # 4a. open_and_search_app BLOCKED without allow_side_effects=True
            r4_blocked = run_workflow(
                "open_and_search_app",
                {"package_name": "com.android.settings", "query": "wifi"},
                client=client,
                allow_side_effects=False,
                telemetry=TelemetryWriter(Path(tmp) / "r4b.jsonl", redactor),
                ledger=AttemptLedger(Path(tmp) / "l4b.json"),
            )
            self.assertEqual(r4_blocked.status, "halted")
            self.assertEqual(r4_blocked.error_code, "SIDE_EFFECT_BLOCKED")
            self.assertEqual(r4_blocked.steps_executed, 0)

            # 4b. open_and_search_app ALLOWED with allow_side_effects=True
            r4_ok = run_workflow(
                "open_and_search_app",
                {"package_name": "com.android.settings", "query": "wifi"},
                client=client,
                allow_side_effects=True,
                telemetry=TelemetryWriter(Path(tmp) / "r4.jsonl", redactor),
                ledger=AttemptLedger(Path(tmp) / "l4.json"),
            )
            self.assertEqual(r4_ok.status, "ok")
            self.assertEqual(r4_ok.steps_executed, 6)
            self.assertEqual(r4_ok.total_llm_tokens, 0)
            self.assertNotIn(secret, json.dumps(r4_ok.to_dict()))


if __name__ == "__main__":
    unittest.main()
