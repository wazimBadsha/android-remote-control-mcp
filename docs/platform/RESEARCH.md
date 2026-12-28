# Phase 2 — Deep Research & Competitive Analysis

- **Research date:** 2026-12-29
- Findings explicitly distinguish **verified facts** (with source links) from **architectural recommendations** for DroidPilot MCP.

---

## 1. Competitive Landscape Comparison

| Dimension | DroidPilot MCP (ARC MCP base) | Mobilerun (`droidrun/mobilerun`) | `mobile-next/mobile-mcp` | `callstackincubator/agent-device` | `android-mcp-server` variants |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Execution Host** | **On-device** Ktor MCP server (no PC/USB needed) | Cloud-hosted real device fleets (+ optional portal app) | Local Node.js bridge (USB/emulators or cloud) | Local Node.js 22+ CLI / MCP + cloud | Local Python/Node bridge via ADB |
| **Platforms** | Android 13+ (API 33+) | Android & iOS | Android & iOS | Android, iOS, HarmonyOS, tvOS, Web, Desktop | Android only |
| **UI Perception** | Multi-window A11y compact tree + annotated/node screenshots | A11y tree + screenshots | Token-efficient A11y tree + screenshot fallback | A11y snapshots + explicit refs/selectors | `uiautomator` XML dumps + screenshots |
| **Latency & Token Cost** | **Low** (10–100 ms on-device, compact text tree) | Cloud round-trip | Low local latency, text-first | Low local latency, text-first | Higher (ADB XML overhead) |
| **Remote Access** | Built-in tunnel options (upstream signed `arc-tunnel`, Cloudflare, ngrok) | Managed cloud HTTPS + OAuth | Primarily local / Mobile Next Cloud | Local / Agent Device Cloud | Local ADB / LAN only |
| **Built-in Auth / OAuth** | **Yes** — Bearer + self-contained OAuth 2.1 + CIMD + 2-digit approval | Cloud OAuth | Local trust / cloud auth | Local / cloud workspace | None (local stdio) |
| **On-Device PII Redaction** | **Yes** (`:privacy` deterministic + ONNX model) | No built-in on-device NER documented | No | No | No |
| **Workflow Orchestration** | **New (`orchestrator/`): plan → approve → verify → audit** | Built-in cloud AI agents | Tool provider only (delegates to client LLM) | Agent driver + evidence capture | Tool provider only |
| **Multi-Device Scale** | Planned registry in `orchestrator/` (single phone active today) | High (parallel cloud pools, proxies, eSIM) | Host-limited | Coordinates parallel agent worktrees | Serial-based ADB |

### Verified Sources
- Mobilerun / DroidRun: https://github.com/droidrun/mobilerun (and https://mobilerun.ai/)
- Mobile Next `mobile-mcp`: https://github.com/mobile-next/mobile-mcp
- Callstack `agent-device`: https://github.com/callstackincubator/agent-device / https://mcpservers.org/
- `android-mcp-server` (ADB-based): https://github.com/martingeidobler/android-mcp-server and https://github.com/minhalvp/android-mcp-server

---

## 2. MCP Specification Evolution (Verified Facts)

| Spec Version | Key Additions | DroidPilot MCP Status |
| :--- | :--- | :--- |
| **`2025-03-26`** | Streamable HTTP transport (`POST` single endpoint, JSON or SSE), OAuth 2.1 authorization framework | **Implemented & verified live** (`android-remote-control-mcp v1.14.0`) |
| **`2025-06-18`** | `MCP-Protocol-Version` header, structured tool outputs, **Elicitation (Form mode)** | Partial — structured JSON text returned; protocol header & form elicitation are roadmap items |
| **`2025-11-25`** | **OAuth Client ID Metadata Documents (CIMD)**, **URL mode Elicitation** (out-of-band secure flows), **Experimental Tasks** (long-running async operations; later moved to extension) | **CIMD implemented** in `mcp/oauth/`; URL-mode Elicitation & async Tasks modeled in `orchestrator/` roadmap |

### Verified Sources
- Model Context Protocol Streamable HTTP & Changelog: https://modelcontextprotocol.io/ and https://modelcontextprotocol.info/

---

## 3. Mobile AI Agent Security & Indirect Prompt Injection (Verified Facts)

- **Core problem:** LLM/VLM agents make no hard architectural distinction between trusted instructions and untrusted UI/notification/web data. Hidden text, malicious chat messages, or web overlays read via the Android Accessibility tree can trigger **goal hijacking** and **confused-deputy execution** (OWASP LLM Top 10 / Prompt Injection guidance: https://owasp.org/).
- **"Lethal Trifecta" on mobile:** Combining (1) untrusted screen/notification input, (2) access to sensitive local data (OTPs, emails, banking apps), and (3) external actions (send message, shell, HTTP requests) creates severe exfiltration risk if unconstrained.
- **Proven mitigations:**
  - Server-side policy enforcement (never rely solely on prompt warnings).
  - Structural **Human-in-the-Loop (HITL)** approval gates bound to exact action parameters before any external send/submit/delete/settings change.
  - Package allowlists/denylists blocking sensitive apps (banking, authenticators, password managers, control-plane UI).
  - Postcondition verification + bounded retries (never blindly repeat non-idempotent mutations).
  - Data minimization & redaction before text reaches cloud LLM providers.

### Verified Sources
- OWASP Prompt Injection: https://owasp.org/
- Cloud Security Alliance (Agentic AI threat patterns): https://cloudsecurityalliance.org/
- Android Accessibility & Sensitive Data docs: https://developer.android.com/

---

## 4. Synthesis: Adopt vs. Preserve vs. Skip

| Decision | Item | Rationale |
| :--- | :--- | :--- |
| **Preserve** | On-device Ktor MCP server + multi-window compact A11y tree | Beats ADB bridges on latency, portability, and token efficiency. |
| **Preserve** | OAuth 2.1 + CIMD + `AndroidKeyStore` E2E TLS design | Already ahead of most open-source mobile MCP tools. |
| **Improve (Now)** | Least-privilege defaults, `send_intent` self-block, `ShareReceiverActivity` guard, live token rotation, caller-scoped idempotency, security headers | Closes concrete high-severity findings discovered in Phase 1. |
| **Differentiate (Now)** | **Intelligent Phone Workflow Orchestrator** (`orchestrator/`) | Bridges raw tool calls and safe everyday delegation: plan → policy check → payload-bound approval → execute → stale-screen/postcondition verify → redacted evidence report. |
| **Differentiate (Now)** | Zero-dependency landing page & unified docs portal (`site/`) driven by `brand/brand.config.json` | Eliminates scattered branding and separate `gh-pages`/Playwright friction. |
| **Skip (Over-engineering)** | Managed cloud phone fleet / Kubernetes microservices / eSIM pools | Unnecessary infrastructure complexity for a local-first personal Android AI platform. |
| **Skip (Unsafe)** | Auto-bypassing Android permission dialogs or silent message sending | Violates security invariants and increases prompt-injection blast radius. |
