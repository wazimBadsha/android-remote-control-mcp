# Notice & Attribution

**DroidPilot MCP** is a modified derivative work built on top of **Android Remote Control MCP (ARC MCP)**, licensed under the **GNU General Public License v3.0 or later** with the additional permission under section 7 for combining with Google Play services client libraries. See [LICENSE.md](LICENSE.md) for full license terms and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for bundled dependencies, models, data, and artwork.

## Upstream Work (Preserved Attribution)

- **Original project:** Android Remote Control MCP (`https://github.com/danielealbano/android-remote-control-mcp`)
- **Original author & copyright holder:** Daniele Salvatore Albano (Copyright 2026-2027)
- **Original free E2E tunnel daemon:** `https://github.com/danielealbano/android-remote-control-mcp-tunneld`
- **Important tunnel notice:** The upstream free E2E HTTPS tunnel (`*.d.arc-tunnel.io`) only accepts official signed release APKs published by upstream. Self-built or modified APKs (including custom DroidPilot MCP builds) must use **Cloudflare Tunnel**, **ngrok**, or **local/LAN** connectivity.

## Independent Modifications & Additions

The following modifications and new platform components are authored and maintained by **Badhusha K** (`connectmemba@gmail.com`, `https://github.com/wazimBadsha`, `https://badhusha-dev.vercel.app/`), starting 2026-12-29 on branch `feat/droidpilot-platform`:

- Centralized branding and identity configuration (`brand/brand.config.json`, `BrandConfig.kt`).
- Security and privacy hardening patches across `IntentDispatcherImpl`, `ShareReceiverActivity`, `IdempotencyStore`, `McpServer`, `BearerTokenAuth`, `OAuthConsentPage`, `OAuthPolicy`, `UtilityTools`, `NotificationProviderImpl`, `ShellCommandAuthorizer`, `GithubReleaseChecker`, `ToolPermissionsConfig`, `ServerConfig`, `SettingsRepositoryImpl`, and `data_extraction_rules.xml`.
- **Intelligent Phone Workflow Orchestrator** (`orchestrator/`) with policy enforcement, cryptographic approval binding, caller-scoped idempotency, stale-screen detection, postcondition verification, redacted audit timeline, and MCP Streamable HTTP client/server gateway.
- **Product Landing Page & Documentation Portal** (`site/`) and platform blueprint (`docs/platform/`).
- Automated Node.js test suites for the orchestrator, landing page, documentation links, and brand consistency.

The Kotlin package identifier (`com.danielealbano.androidremotecontrolmcp`) is intentionally retained for upstream compatibility, upgrade continuity, and clear attribution.
