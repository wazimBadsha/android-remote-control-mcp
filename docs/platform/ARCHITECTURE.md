# Phases 3 & 4 — Product Vision & Target Architecture (`DroidPilot MCP`)

## 1. Product Vision

**Central experience:**
> *"My AI agent understands my request, plans the safe steps, asks approval for anything consequential, interacts with my Android device, verifies the result, and reports back with evidence."*

**Product name:** **DroidPilot MCP** (configured centrally in `brand/brand.config.json` and `BrandConfig.kt`).

### Target AI Client Compatibility Matrix

| Client | Transport | Auth Method | Setup Pattern | Verified Limits / Notes |
| :--- | :--- | :--- | :--- | :--- |
| **ChatGPT** | Streamable HTTP (`POST /mcp`) | OAuth 2.1 + PKCE S256 (CIMD / DCR) | `chatgpt.com/plugins` → Add custom MCP server → 2-digit approval | Plugin must be added via web browser; works in Android app afterward. |
| **Gemini** | Streamable HTTP (`POST /mcp`) | OAuth 2.1 + PKCE S256 (DCR) | `gemini.google.com/customize/connectors` → Custom → Approve Google | Requires personal 18+ account, English UI, Gemini History ON (where available). |
| **Claude.ai** | Streamable HTTP (`POST /mcp`) | OAuth 2.1 + PKCE S256 (CIMD) | `claude.ai/plugins` → Add custom connector → 2-digit approval | Free tier supports 1 custom connector (beta per upstream docs). |
| **Kimi** | Streamable HTTP (`POST /mcp`) | OAuth 2.1 | Kimi Work Plugin Builder | Untested on a real Kimi account in this repo. |
| **Gemini CLI / Claude Code / Cursor** | Streamable HTTP (`POST /mcp`) or Orchestrator stdio MCP | Bearer token header (or local orchestrator wrapping Bearer) | `mcp-streamable-http.local.json` (gitignored) | Use `httpUrl` for Gemini CLI `settings.json`; `url` for clients expecting `url`. |
| **Own Cloud / Local Agents** | Streamable HTTP (`POST /mcp`) | Bearer token | `orchestrator/` CLI or Streamable HTTP MCP client | Always enforce read-only default + payload-bound approval + max-1-attempt on mutations. |

*Do not assume identical client features across providers; OAuth CIMD, Elicitation, and Task extensions vary by client.*

### Core Everyday Workflows (Validated Against Actual Capabilities)

1. **Intelligent message assistance:** Read threads via UI tree, categorize/summarize, draft replies (`type_*`), **require explicit approval before Send**.
2. **Cross-app research:** Open permitted apps, extract screen text, compare options/prices/ETAs in a structured summary (read-only).
3. **Mobile form assistance:** Pre-fill forms/tickets/expenses, **stop with approval checkpoint before Submit/Pay**.
4. **Daily personal briefing:** Read permitted task/chat/calendar screens (or opt-in APIs) and generate prioritized action items.
5. **AI-powered mobile testing:** Navigate apps, capture annotated/node screenshots, detect layout/text regressions, report evidence.
6. **Phone settings assistance:** Navigate and explain settings, **require explicit approval before toggling sensitive settings**.
7. **Intelligent cleanup:** Review repetitive items/subscriptions/chats, batch recommendations with explicit review before delete/unsubscribe.
8. **Desktop-to-phone continuity:** Open specific app/screen/reference from desktop agent, return extracted text/summary.
9. **Accessibility assistance:** Explain unfamiliar screens, list controls, guide users step-by-step.
10. **Mobile knowledge capture:** Extract non-exportable screen text, summarize, write to approved local destination.

---

## 2. Target Modular Architecture

```mermaid
flowchart TB
    subgraph Clients["AI Clients & Developer Entrypoints"]
        Web["ChatGPT / Claude / Gemini / Kimi"]
        CLI["Gemini CLI / Claude Code / Cursor / Cloud Agent"]
        Site["Landing Page & Docs Portal (site/)"]
    end

    subgraph Orchestrator["Intelligent Phone Workflow Orchestrator (orchestrator/)"]
        Planner["Planner\n(NL intent -> typed step plan)"]
        Policy["Policy Engine\n(read-only default, risk tiers, app denylist)"]
        Approval["Approval Manager\n(CSPRNG ID, SHA-256 payload binding, TTL, single-use)"]
        Verifier["Result Verifier\n(SHA-256 screen fingerprint, stale-UI check, postconditions)"]
        Idem["Caller-Scoped Idempotency\n((callerId, stepId, payloadHash))"]
        Audit["Redacted Audit Timeline\n(JSONL, PII/secret scrubbing, evidence report)"]
        Client["Streamable HTTP MCP Client\n(2025-03-26, AbortController, bounded read retries)"]
        Stdio["Stdio MCP Gateway\n(workflow_plan / approve / execute / cancel / report)"]
    end

    subgraph Device["Android Device Runtime (:app + :privacy)"]
        Brand["BrandConfig\n(mirrored from brand/brand.config.json)"]
        Ktor["Ktor Server + Live Auth Snapshot\n(Security headers, path guard)"]
        OAuth["OAuth 2.1 + CIMD + PKCE"]
        Tools["Hardened Tool Registry\n(least-privilege OFF_BY_DEFAULT_TOOLS)"]
        Privacy[":privacy PII Engine\n(deterministic + ONNX model)"]
        A11y["McpAccessibilityService\n(multi-window tree + screenshots)"]
    end

    CLI --> Stdio
    Stdio --> Planner
    Planner --> Policy
    Policy --> Approval
    Approval --> Verifier
    Verifier --> Idem
    Idem --> Client
    Client --> Audit
    Web -->|"OAuth + Streamable HTTP /mcp"| Ktor
    Client -->|"Bearer + Streamable HTTP /mcp"| Ktor
    Ktor --> OAuth
    Ktor --> Tools
    Tools --> Privacy
    Tools --> A11y
```

### Architectural Decisions & Justifications

| Decision | Justification |
| :--- | :--- |
| **Keep Kotlin/Jetpack Compose/Ktor on Android** | Existing implementation is solid, fast (10–100 ms), and already tested with 410+ unit tests; rewriting would destroy reliability for zero gain. |
| **Keep Kotlin package `com.danielealbano.androidremotecontrolmcp`** | Preserves upgrade compatibility, upstream clarity, and avoids breaking intents/tests/attribution. Brand identity is centralized in `BrandConfig` + `brand/brand.config.json`. |
| **Build Orchestrator as zero-dep Node.js 24 ESM (`orchestrator/`)** | Runs immediately in this environment and alongside any coding agent (`claude`, `gemini`, `cursor`), works with **both** upstream signed `v1.14.0` APKs (preserving the free E2E tunnel!) and custom DroidPilot builds, zero npm supply-chain risk, and 100% testable with `node --test`. |
| **Build Landing Page & Docs as static Node 24 generator (`site/`)** | Eliminates separate `gh-pages` branch and Playwright runtime bloat; compiles directly from `brand/brand.config.json` with deterministic link/secret checks. |
| **Avoid microservices / cloud databases** | Local-first personal automation needs zero backend fleet; append-only redacted JSONL audit logs and in-memory/file state keep the attack surface tiny. |

### Safety Invariants Enforced by the Orchestrator

1. **Read-only by default:** Every plan tags steps with `READ_ONLY`, `DRAFT`, `EXTERNAL_SEND`, `STATE_CHANGE`, `DESTRUCTIVE`, or `SENSITIVE_APP`. Non-`READ_ONLY` steps never execute without policy allowance and explicit human approval.
2. **Cryptographic approval binding:** Approval tokens bind to `SHA-256(stepId + tool + canonicalArgs + targetApp)`. If an agent modifies even one character after approval, execution fails closed.
3. **Single-use & expiring approvals:** Approvals expire (default 5 min), are consumed atomically on use, and support instant cancellation via `AbortController`.
4. **Hard app denylist:** Banking, UPI/payment, authenticator, password-manager, and control-plane (`com.danielealbano.androidremotecontrolmcp`) packages are blocked by default from automated interaction steps.
5. **No unverified success claims:** Every action captures a SHA-256 screen fingerprint before/after execution. Unchanged or missing postconditions report `UNVERIFIED` / `STALE_UI`, never `SUCCEEDED`.
6. **Bounded retries:** Only `READ_ONLY` calls may retry (max 2 retries with backoff). All mutating calls enforce **max 1 attempt** plus caller-scoped idempotency keys.
7. **Zero secret leakage:** Audit logs redact Bearer tokens, JWTs, UUIDs, API keys, OTP codes, emails, and phone numbers before writing JSONL or rendering reports.
8. **Untrusted content boundary:** Device text returned to calling LLMs is tagged with explicit untrusted-data framing to reduce indirect prompt injection risk.
