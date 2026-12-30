# ARC Smart Macro, Gemini Decision API & Guardrail MCP Proxy — Complete Plan

## 1. Architecture: Hybrid 2-Tier Execution
This enhancement turns `orchestrator/` into a **zero-dependency Python 3.12 MCP Server Proxy** (`stdio` + Streamable HTTP) with a **Deterministic-First + Gemini Decision API Escalation** engine that sits between any MCP client (ChatGPT, Claude, Gemini, Antigravity) and the untouched official Android ARC MCP APK (`v1.14.0`).

- **Tier 0 — Deterministic Fast Path (0 LLM tokens, ~690 ms/step)**:
  Executes declarative JSON workflows (`orchestrator/workflows/*.json`) over persistent HTTP/1.1 keep-alive (`ArcMcpClient`) with strict `policy.py` allowlisting and pre-network `android_shell_*` hard-deny.
- **Tier 1 — Gemini Decision API Escalation (`orchestrator/src/gemini_decision.py`)**:
  Invoked **only** when a deterministic step hits an unexpected screen/dialog, or when a workflow explicitly requests structured classification/triage (e.g., notification prioritization).
  - **Transport**: Direct stdlib HTTPS POST to `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` using `x-goog-api-key: $GEMINI_API_KEY` (zero third-party SDKs).
  - **Models**: Default `gemini-3.5-flash-lite` (fastest, lowest-cost routing/decision tier), overridable via `GEMINI_DECISION_MODEL` (e.g., `gemini-helium` for harder reasoning).
  - **Structured Output Contract**: Enforces `responseMimeType: "application/json"` + `responseSchema` server-side, then validates every response through `llm_boundary.py` (`wrap_untrusted_screen_data` on input, `validate_llm_escalation` on output).
  - **Safety & Budget Caps**: Data-only decisions (no raw tool names, no shell strings, no code fences), hard cap `max_escalations=2` per run, exact token usage (`promptTokenCount` / `candidatesTokenCount`) recorded in `telemetry.py`, fail-closed on missing key/network/schema violation.
- **Tier 2 — Drop-In MCP Proxy (`orchestrator/src/mcp_proxy.py`)**:
  Exposes allowlisted keep-alive Android tools + 4 high-level macro tools (`arc_list_workflows`, `arc_run_workflow`, `arc_save_workflow`, `arc_health_check`) over `stdio` and Streamable HTTP.

## 2. Real Human Usefulness & Upstream Contribution Value
1. **90%+ fewer tokens & 3× lower latency**: Routine multi-step tasks run in 1 MCP call at 0 LLM tokens; fallback calls use `gemini-3.5-flash-lite` only on exceptions.
2. **Self-healing without losing control**: Unexpected popups or slightly shifted labels get a bounded, schema-validated recovery hint instead of crashing a workflow—while never letting an LLM run shell commands or double-tap destructive actions.
3. **Works with every AI client & self-hosted OCI `tunneld`**: Drop-in for Antigravity, Claude Desktop, and ChatGPT; zero APK edits so official signing and hardware attestation remain intact.

## 3. Structured 4-Iteration Execution Plan
- **`cmd-003` — Declarative Workflow Engine + 4 Built-In Workflows**:
  - `orchestrator/src/workflow_engine.py`: JSON schema validator, `{{param}}` substitution, `read_only` vs `side_effect` enforcement, `save_workflow` with path-traversal/tool-allowlist guards.
  - `orchestrator/workflows/`: `settings_battery_check.json`, `device_status_snapshot.json`, `triage_notifications.json`, `open_and_search_app.json`.
  - `orchestrator/tests/test_workflow_engine.py`: Full unit + mock tests.
- **`cmd-004` — Gemini Decision API Client & Bounded Escalation**:
  - `orchestrator/src/gemini_decision.py`: Pure-stdlib REST client for `generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` with `responseMimeType: "application/json"`, `responseSchema`, redacted error handling, and `llm_boundary.py` double-validation.
  - Wire optional bounded escalation (`allow_gemini_decision`, `max_escalations=2`) into `workflow_engine.py` + token accounting into `telemetry.py`.
  - `orchestrator/tests/test_gemini_decision.py`: Mock HTTP tests for valid JSON decision, schema/injection rejection, missing key fail-closed, timeout/HTTP error redaction, and escalation budget cap.
- **`cmd-005` — Drop-In MCP Proxy Server (`stdio` + Streamable HTTP)**:
  - `orchestrator/src/mcp_proxy.py`: JSON-RPC 2.0 MCP server (`initialize`, `tools/list`, `tools/call`) proxying allowlisted Android tools over keep-alive + exposing `arc_list_workflows`, `arc_run_workflow`, `arc_save_workflow`, `arc_health_check`.
  - `orchestrator/tests/test_mcp_proxy.py`: Protocol, auth, allowlist-block, and macro-tool integration tests.
- **`cmd-006` — Upstream PR Package & Live E2E Verification**:
  - Fix `.gitignore` so `orchestrator/deploy/.env.oci.example` is tracked cleanly.
  - Write `orchestrator/README.md` (architecture, Gemini Decision API env vars, Antigravity/Claude/ChatGPT setup snippets, live latency & token benchmarks).
  - Run full test suite + live read-only E2E workflow call through `mcp_proxy.py` on Pixel 7a.

## 4. Non-Negotiable Guardrails
- Zero third-party Python dependencies (pure Python 3.12 stdlib).
- No `app/` Kotlin edits or APK re-signing; `site/` untouched; `.commander-bridge/` gitignored.
- Zero secrets (`GEMINI_API_KEY`, `ARC_MCP_BEARER_TOKEN`) in files, git commits, traces, or stdout.
- No `git push` without explicit user approval.
