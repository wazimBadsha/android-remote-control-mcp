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
  Exposes the **7 allowlisted UI tools** + **6 macro tools** (`arc_list_workflows`, `arc_run_workflow`, `arc_save_workflow`, `arc_run_batch`, `arc_export_recorded_workflow`, `arc_health_check`) over `--transport stdio` or Bearer-authenticated `--transport http` (`POST /mcp`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/FORK_INTEGRATION_PLAN.md](docs/FORK_INTEGRATION_PLAN.md).

## Security Guardrails

- Exact 7-tool UI allowlist (`android_open_app`, `android_open_uri`, `android_wait_for_node`, `android_click_node`, `android_type_replace_text`, `android_scroll_to_node`, `android_get_screen_state`); pre-network hard-deny for `android_shell_*`, intents, clipboard, SMS, calls, and files (`TOOL_NOT_ALLOWED`).
- Fail-closed guards: `MISSING_NODE`, `TRUNCATED_SCREEN`, `LOGIN_REQUIRED` (`pwd` flag / login wall), `CAPTCHA_DETECTED`, `HITL_REQUIRED` (approval hash bound to `(step_id, node_id, draft_hash)` on `Apply|Submit|Send|Confirm`), `MAX_ATTEMPTS_EXCEEDED` (atomic `fsync` + `os.replace` ledger persisted before invocation), `SIDE_EFFECT_BLOCKED`.
- `SecretRedactor` scrubs `Authorization`, `Bearer *`, env secrets (`ARC_MCP_BEARER_TOKEN`, `GEMINI_API_KEY`), and `pwd`-flagged node text before logging/truncating.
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

## Live Tunnel Benchmarks (Pixel 7a, Official `v1.14.0`, 0 LLM Tokens)

| Run | Steps | Total ms | p50 ms | p95 ms | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| Baseline (`urllib.request`, new TLS/call) | 6/6 ok | 13,835.96 | 2,118.70 | 3,452.53 | 1 connection per RPC |
| Keep-alive (`http.client`, `conn_opens=1`, `conn_reused=6`) | 6/6 ok | 6,299.75 | 691.52 | 2,259.09 | **2.20× total / 3.06× p50 speedup** |
| Proxy E2E (`ArcMcpProxy`, `device_status_snapshot`) | 3/3 ok | — | 1,631.86 | 1,681.90 | `android_shell_exec` blocked pre-network |
| Batch + Digest (`arc_run_batch`, `compact_screen=True`) | 2/2 ok | 1,397.62 | 698.81 | 842.64 | `1220 → 151` chars (**87.6% reduction**), `conn_opens=1`, `0` tokens |

## Self-Hosted OCI Always Free `tunneld`

See [docs/OCI_TUNNELD_SELF_HOST_PLAN.md](docs/OCI_TUNNELD_SELF_HOST_PLAN.md) and `deploy/` (`docker-compose.oci.yml`, `.env.oci.example`, `tunneld.env.example`). Prebuilt `linux/amd64` + `linux/arm64` images are verified from `wazimBadsha/android-remote-control-mcp-tunneld`.
