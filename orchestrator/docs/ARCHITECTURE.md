# Orchestrator Architecture (Local-First, Zero-Dependency Python 3.12)

`orchestrator/` sits between MCP clients (Antigravity, Claude Desktop, ChatGPT, custom workers) and the untouched official `android-remote-control-mcp` Android APK (`v1.14.0+`).

```mermaid
flowchart LR
    Client["MCP Client (stdio / HTTP)"] --> Proxy["mcp_proxy.py (ArcMcpProxy)"]
    Proxy --> Policy["policy.py (7-tool allowlist, HITL, max_attempts=1)"]
    Policy --> Digest["screen_digest.py (prune + hash + diff)"]
    Policy --> WF["workflow_engine.py (JSON DAG + fallback selectors)"]
    WF --> KA["mcp_client.py (HTTP/1.1 keep-alive, TLS 1.2+ ALPN)"]
    KA --> Phone["Android ARC MCP v1.14.0 (official APK)"]
    WF -. "MISSING_NODE / TRIAGE (opt-in)" .-> Local["local_decision.py (Ollama qwen2.5:3b, loopback)"]
    Local -. "allow_cloud_fallback=True only" .-> Cloud["gemini_decision.py (gemini-3.5-flash-lite)"]
    Local --> Boundary["llm_boundary.py (data-only JSON validator)"]
    Cloud --> Boundary
    Proxy --> Tel["telemetry.py (redacted JSONL + p50/p95 gate)"]
```

## Execution Tiers

1. **Tier 0 — Deterministic Fast Path (`0` LLM tokens, default)**:
   - Persistent HTTP/1.1 keep-alive (`conn_opens=1`, `p50=691 ms` over `arc-tunnel.io`; **`p50=105.39 ms`, `p95=118.33 ms` over USB `127.0.0.1:8080`** — `recommend_kotlin_port: false`).
   - Mutation-invalidated read-only screen cache (`DEFAULT_SCREEN_CACHE_TTL_MS=1500`, `0` disables) + stateful `arc_screen_diff` macro tool (`95.4%` reduction live on Tunnel, `cache_hit=true` on repeat reads).
   - `arc_run_batch` executes 1..8 allowlisted steps in a single MCP round-trip (pre-network validation across ALL steps before step 1 fires).
   - `screen_digest.py` prunes raw accessibility trees to interactive/labeled nodes (`87.6%` reduction measured live on Pixel 7a) and diffs subsequent reads (`added`/`removed`/`modified`).
   - `fallback_selectors` recover from minor UI shifts (`resource_id` → `content_desc` → `text`) at `0` LLM tokens.
   - `arc_export_recorded_workflow` converts successful session calls into validated reusable JSON workflows.
2. **Tier 1 — Local-First Decision Adapter (`local_decision.py`, `0` cloud cost)**:
   - Loopback-only Ollama HTTP client (`http://127.0.0.1:11434/api/chat`, default `qwen2.5:3b`, verified installed locally).
   - Uses native `OLLAMA_DECISION_FORMAT_SCHEMA`, `num_predict=120`, and compact one-shot anti-echo system prompt (**`19.8s` warm CPU-only**, 4.47× faster than `88.4s` pre-fix, `echoed_tools=[]`, `0` cloud tokens).
   - Refuses non-loopback hosts by default so phone screen context never leaves the machine.
3. **Tier 2 — Optional Cloud Fallback (`gemini_decision.py`, opt-in only)**:
   - Disabled unless `allow_cloud_fallback=True` is explicitly set AND local Ollama is unavailable (never falls back on `LLM_BOUNDARY_VIOLATION`).
   - Double-validated via server `responseSchema` + `llm_boundary.py` (`match_score`, `reasons`, `draft_answers`, `recovery_hint`, `additionalProperties=false`), hard cap `max_escalations=2`.

## Module Index

| File | Responsibility |
| --- | --- |
| `src/mcp_client.py` | HTTP/1.1 keep-alive Streamable HTTP client, strict TLS 1.2+ ALPN, 3xx block, stale-EOF 1× retry (read-only only), redacted errors |
| `src/policy.py` | 7-tool allowlist, preflight `android_shell_*` hard-deny, screen/injection guards (`TRUNCATED_SCREEN`, `LOGIN_REQUIRED` incl. `v1.14.0` TSV `cols[6]` `pwd`, `CAPTCHA_DETECTED`, `MISSING_NODE`), HITL hash + atomic `AttemptLedger` |
| `src/telemetry.py` | `SecretRedactor` (`Authorization`, `Bearer *`, env secrets, `pwd` lines), append-only JSONL, p50/p95 + Kotlin gate |
| `src/llm_boundary.py` | Strict data-only JSON validator rejecting extra keys, tool/shell strings, code fences, injection phrases |
| `src/screen_digest.py` | Node pruner, SHA-256 screen hash, `diff_screen_states` |
| `src/workflow_engine.py` | Declarative JSON loader/validator/runner, `{{param}}` substitution, fallback selectors, `save_workflow`, bounded escalation hook |
| `src/local_decision.py` | Loopback-only Ollama client + `LocalFirstDecisionRouter` |
| `src/gemini_decision.py` | Optional stdlib Gemini Decision API client (`x-goog-api-key` env-only) |
| `src/mcp_proxy.py` | Thread-safe `stdio` + Bearer-auth HTTP MCP server exposing 7 UI + 7 `arc_*` macro tools (incl. mutation-invalidated screen cache & `arc_screen_diff`) |
| `src/runner.py` | Standalone deterministic smoke runner (`--mock` / `--live`) |
