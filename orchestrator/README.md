# ARC Orchestrator & Guardrail MCP Proxy (`orchestrator/`)

Zero-dependency Python 3.12 stdlib **deterministic-first MCP proxy** sitting between any MCP client (Antigravity, Claude Desktop, ChatGPT, custom workers) and the untouched official `android-remote-control-mcp` Android APK (`v1.14.0+`).

## Architecture

- **Tier 0 — Deterministic Keep-Alive Path (`0` LLM tokens, default)**:
  Persistent HTTP/1.1 keep-alive (`ArcMcpClient`, strict TLS 1.2+ ALPN, 3xx redirect block, stale-EOF 1× retry for read-only calls only), declarative JSON workflows (`orchestrator/workflows/*.json`) with `fallback_selectors`, and `screen_digest.py` node pruning/diffing (`87.6%` char reduction measured live).
- **Tier 1 — Local-First Decision Adapter (`local_decision.py`, `0` cloud cost)**:
  Loopback-only Ollama client (`http://127.0.0.1:11434/api/chat`, default `qwen2.5:3b`) + `LocalFirstDecisionRouter`. Never sends screen text off-machine unless cloud fallback is explicitly opted in.
- **Tier 2 — Optional Cloud Fallback (`gemini_decision.py`, opt-in only)**:
  Fires **only** when `allow_cloud_fallback=True` AND local Ollama is unavailable (never on `LLM_BOUNDARY_VIOLATION`). Uses stdlib HTTPS POST with `responseSchema`, `wrap_untrusted_screen_data()`, `llm_boundary.py` double-validation, and hard cap `max_escalations=2`.
- **MCP Proxy (`mcp_proxy.py`)**:
  Exposes the **7 allowlisted UI tools** + **7 macro tools** (`arc_list_workflows`, `arc_run_workflow`, `arc_save_workflow`, `arc_run_batch`, `arc_screen_diff`, `arc_export_recorded_workflow`, `arc_health_check`) over `--transport stdio` or Bearer-authenticated `--transport http` (`POST /mcp`), with a **mutation-invalidated read-only screen cache** (`DEFAULT_SCREEN_CACHE_TTL_MS=1500`, `0` disables, `--screen-cache-ttl-ms` CLI flag).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/FORK_INTEGRATION_PLAN.md](docs/FORK_INTEGRATION_PLAN.md).

## Security Guardrails

- Exact 7-tool UI allowlist (`android_open_app`, `android_open_uri`, `android_wait_for_node`, `android_click_node`, `android_type_replace_text`, `android_scroll_to_node`, `android_get_screen_state`); pre-network hard-deny for `android_shell_*`, intents, clipboard, SMS, calls, and files (`TOOL_NOT_ALLOWED`).
- Fail-closed guards: `MISSING_NODE`, `TRUNCATED_SCREEN`, `LOGIN_REQUIRED` (`pwd` flag / login wall), `CAPTCHA_DETECTED`, `HITL_REQUIRED` (approval hash bound to `(step_id, node_id, draft_hash)` on `Apply|Submit|Send|Confirm`), `MAX_ATTEMPTS_EXCEEDED` (atomic `fsync` + `os.replace` ledger persisted before invocation), `SIDE_EFFECT_BLOCKED`.
- `SecretRedactor` scrubs `Authorization`, `Bearer *`, env secrets (`ARC_MCP_BEARER_TOKEN`, `GEMINI_API_KEY`), and `pwd`-flagged node text before logging/truncating.
- `policy.py` detects ARC `v1.14.0` TSV `pwd` flags (`cols[6]`) in `inspect_screen_state()` as `LOGIN_REQUIRED` (zero false positives on text/resource IDs).
- `llm_boundary.py` enforces strict data-only JSON (`match_score`, `reasons`, `draft_answers`, `recovery_hint`, `additionalProperties=false`) and rejects tool names, shell commands, code fences, and prompt-injection phrases.

## Environment Variables (Env-Only — Never Commit Secrets)

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `ARC_MCP_URL` | Live / Proxy | — | Streamable HTTP endpoint (`https://<tunnel>/mcp` or `http://127.0.0.1:8080/mcp`) |
| `ARC_MCP_BEARER_TOKEN` | Live / Proxy | — | Upstream Android MCP Bearer token |
| `ARC_PROXY_BEARER_TOKEN` | HTTP Proxy | — | Client-to-proxy Bearer token (`--transport http` only) |
| `OLLAMA_HOST` | Optional | `http://127.0.0.1:11434` | Loopback-only local Ollama endpoint (Tier 1 default) |
| `OLLAMA_DECISION_MODEL` | Optional | `qwen2.5:3b` | Local Ollama model tag for Tier 1 decisions |
| `GEMINI_API_KEY` | Cloud fallback only | — | Google AI Studio key (used only if `allow_cloud_fallback=True`) |
| `GEMINI_DECISION_MODEL` | Optional | `gemini-3.5-flash-lite` | Override cloud Gemini fallback model slug |

## Quickstart

```powershell
# Run full offline unit test suite (zero network, zero secrets)
python -m unittest discover -s orchestrator/tests -v

# Run 6-step deterministic mock smoke flow (0 LLM tokens)
python -m orchestrator.src.runner --mock

# Start stdio MCP proxy (Antigravity / Claude Desktop)
$env:ARC_MCP_URL = "https://<YOUR_TUNNEL_HOST>/mcp"
$env:ARC_MCP_BEARER_TOKEN = "<YOUR_BEARER_TOKEN>"
python -m orchestrator.src.mcp_proxy --transport stdio

# Start loopback HTTP MCP proxy (ChatGPT / remote worker behind TLS proxy)
$env:ARC_PROXY_BEARER_TOKEN = "<YOUR_PROXY_TOKEN>"
python -m orchestrator.src.mcp_proxy --transport http --host 127.0.0.1 --port 8765
```

### Client Config Snippet (`mcpServers`, stdio)

```json
{
  "mcpServers": {
    "arc-proxy": {
      "command": "python",
      "args": ["-m", "orchestrator.src.mcp_proxy", "--transport", "stdio"],
      "env": {
        "ARC_MCP_URL": "https://<YOUR_TUNNEL_HOST>/mcp",
        "ARC_MCP_BEARER_TOKEN": "<YOUR_BEARER_TOKEN>"
      }
    }
  }
}
```

## Live Benchmarks (Pixel 7a, Official `v1.14.0`, 0 Cloud Tokens)

| Run | Target | Steps / Calls | Total ms | p50 ms | p95 ms | Notes |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Baseline (`urllib.request`, new TLS/call) | Tunnel | 6/6 ok | 13,835.96 | 2,118.70 | 3,452.53 | 1 connection per RPC |
| Keep-alive (`http.client`, `conn_opens=1`, `conn_reused=6`) | Tunnel | 6/6 ok | 6,299.75 | 691.52 | 2,259.09 | **2.20× total / 3.06× p50 speedup** |
| Proxy E2E (`ArcMcpProxy`, `device_status_snapshot`) | Tunnel | 3/3 ok | — | 1,631.86 | 1,681.90 | `android_shell_exec` blocked pre-network |
| Batch + Digest (`arc_run_batch`, `compact_screen=True`) | Tunnel | 2/2 ok | 1,397.62 | 698.81 | 842.64 | `1220 → 151` chars (**87.6% reduction**), `conn_opens=1` |
| `stdio` `mcp_proxy.py` + `arc_screen_diff` ×2 | Tunnel | 7 RPCs ok | 10,220.82 | — | — | `14` tools, `d1` **`95.4%` reduction**, `d2` `cache_hit=true`, `token_leaked=false` |
| **USB `stdio` `mcp_proxy.py` (`device_status_snapshot` + `arc_screen_diff` ×2)** | **USB `127.0.0.1:8080`** | **8 RPCs ok** | **821.62** | **105.39** | **118.33** | **`recommend_kotlin_port: false` (<250 ms gate!)**, `conn_opens=1`, `conn_reused=9` (**6.6× p50 / 19.1× p95 vs Tunnel**) |
| **USB `arc_run_batch` (`open_app` + `digest` + `diff`)** | **USB `127.0.0.1:8080`** | **3/3 ok** | **242.31** | **100.17** | **118.42** | **`recommend_kotlin_port: false`**, `open_app=21.69 ms`, `conn_opens=1`, `conn_reused=15`, `0` tokens |
| Full `stdio` E2E matrix (`runner` 6/6 + all workflows + batch + diff ×2 + export) | Tunnel (USB fallback) | 12 RPCs ok | 13,644.01 | 771.07 | 2,414.95 | `conn_opens=1`, `conn_reused=21`, `cache_hits=2`, `export` schema valid, `shell_blocked=true`, `token_leaked=false` |
| Local Ollama `qwen2.5:3b` anti-echo (CPU-only) | Loopback | 1 call | 19,782.11 | — | — | **4.47× faster** vs `88.4s` pre-fix (`num_predict=120`, one-shot prompt), `377` local / **`0` cloud tokens**, `echoed_tools=[]` |

**Approach B (Kotlin `android_run_steps`) verdict**: **Deferred / not needed** — USB `p95=118.33 ms` is less than half the `250.0 ms` threshold; remote latency was dominated by `arc-tunnel.io` WAN RTT.

## Self-Hosted OCI Always Free `tunneld`

See [docs/OCI_TUNNELD_SELF_HOST_PLAN.md](docs/OCI_TUNNELD_SELF_HOST_PLAN.md) and `deploy/` (`docker-compose.oci.yml`, `.env.oci.example`, `tunneld.env.example`). Prebuilt `linux/amd64` + `linux/arm64` images are verified from `wazimBadsha/android-remote-control-mcp-tunneld`.
