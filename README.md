# DroidPilot MCP

**Intelligent, least-privilege Android AI control platform powered by the Model Context Protocol (MCP).**

Connect **ChatGPT**, **Claude**, **Gemini**, **Kimi**, or your own local/cloud AI agents to your Android device through a secure, verifiable, workflow-orchestrated MCP server.

> **Maintainer:** Badhusha K · [Portfolio](https://badhusha-dev.vercel.app/) · [GitHub](https://github.com/wazimBadsha) · [LinkedIn](https://www.linkedin.com/in/badhushak) · [X](https://x.com/badhusha0071) · [connectmemba@gmail.com](mailto:connectmemba@gmail.com)
>
> **Derivative Work & License Attribution:** DroidPilot MCP is a modified derivative of **[Android Remote Control MCP (ARC MCP)](https://github.com/danielealbano/android-remote-control-mcp)** (Copyright 2026–2027 Daniele Salvatore Albano), licensed under **GNU GPLv3 or later** with the section 7 Google Play services exception. See [LICENSE.md](LICENSE.md), [NOTICE.md](NOTICE.md), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

> **Important Tunnel Note:** The upstream free end-to-end encrypted HTTPS tunnel (`*.d.arc-tunnel.io`) only accepts official signed builds published on the upstream Releases page. Self-built or modified DroidPilot APKs must use **Cloudflare Tunnel**, **ngrok**, **local/LAN access**, or a self-hosted `tunneld` instance.

---

## What's New in DroidPilot MCP (`1.14.0-droidpilot.1`)

1. **Centralized Product Identity** — [`brand/brand.config.json`](brand/brand.config.json) and [`BrandConfig.kt`](app/src/main/kotlin/com/danielealbano/androidremotecontrolmcp/brand/BrandConfig.kt) act as the single source of truth for product name, maintainer metadata, links, and upstream attribution.
2. **Intelligent Phone Workflow Orchestrator (`orchestrator/`)** — Zero-dependency Node.js 24 platform layer supporting:
   - Natural-language planning across 10 everyday workflows (draft-only messaging, cross-app research, form pre-fill, daily briefing, UI QA, settings help, cleanup review, desktop-to-phone continuity, accessibility help, knowledge capture).
   - Server-side policy engine (read-only default, risk classification, banking/authenticator/self-UI package denylist).
   - Payload-bound, single-use, expiring human-in-the-loop approvals (CSPRNG IDs + SHA-256 hash binding).
   - Caller-scoped idempotency, bounded read-only retries (max 1 attempt on mutations), stale-screen fingerprinting, and postcondition verification.
   - Redacted JSONL audit timeline and evidence-backed execution reports.
   - CLI and stdio MCP gateway (`workflow_plan`, `workflow_approve`, `workflow_execute`, `workflow_cancel`, `workflow_report`).
3. **Security & Privacy Hardening (Android Source)** — Least-privilege `OFF_BY_DEFAULT_TOOLS`, `blockLocalNetworkDownloads = true`, `send_intent` same-package block, `ShareReceiverActivity` `content://`-only guard, `data_extraction_rules.xml`, caller-scoped `IdempotencyStore`, live Bearer token auth snapshot, `/s/{token}` & `/authorize` security headers, `wait_for_node` plaintext echo fix, own-package notification filter, `ShellCommandAuthorizer` `envs`/`workdir` guard, `isLoopbackRedirect` validation, and `GithubReleaseChecker` host pinning.
4. **Landing Page & Documentation Portal (`site/`)** — Zero-dependency static site generator producing a responsive dark/light landing page and 17-section documentation portal directly from `brand/brand.config.json`.

---

## Quick Start

### 1. Run the Workflow Orchestrator (Node.js 24+)

```powershell
# Run automated tests (uses a local mock Streamable HTTP server — zero real phone actions)
node --test orchestrator/test/*.test.mjs

# Preview an execution plan (read-only, no device required)
node orchestrator/src/cli.mjs plan "Review important WhatsApp messages, draft replies, and check calendar conflicts"

# Check health of a running Android MCP endpoint (set env vars — never commit tokens!)
$env:ARC_MCP_TUNNEL_URL = "https://<your-tunnel-host>"
$env:ARC_MCP_BEARER_TOKEN = "<your-rotated-token>"
node orchestrator/src/cli.mjs mcp-health
```

### 2. Build & Test the Landing Page + Docs Portal

```powershell
node site/scripts/build-site.mjs
node --test site/test/site.test.mjs
# Open site/dist/index.html (Landing Page) or site/dist/docs/index.html (Docs Portal)
```

### 3. Build the Android App (Requires JDK 17+, Android SDK 37, NDK, Go, Rust, Maven)

```powershell
.\gradlew.bat assembleGmsDebug --quiet
```

See [docs/platform/AUDIT.md](docs/platform/AUDIT.md), [docs/platform/RESEARCH.md](docs/platform/RESEARCH.md), [docs/platform/ARCHITECTURE.md](docs/platform/ARCHITECTURE.md), and [docs/platform/ROADMAP.md](docs/platform/ROADMAP.md) for full engineering details.
