# Roadmap, Changelog & Release Preparation

## Current Milestone Status

| Milestone | Scope | Status | Verification |
| :--- | :--- | :--- | :--- |
| **Phase 1 — Audit & Baseline** | Git branch `feat/droidpilot-platform`, full codebase/security audit, toolchain probe | DONE | `docs/platform/AUDIT.md`, `security_review_arc_mcp.md` |
| **Phase 2 — Research** | Competitive landscape (Mobilerun, `mobile-mcp`, `agent-device`, `android-mcp-server`), MCP `2025-03-26`→`2025-11-25`, prompt-injection defenses | DONE | `docs/platform/RESEARCH.md` |
| **Milestone A — Foundation & Security** | `brand/brand.config.json`, `BrandConfig.kt`, `NOTICE.md`, `LICENSE.md` §5a notice, `AboutScreen`/`AboutLinks`/`strings.xml`, 12 targeted Kotlin security patches, `data_extraction_rules.xml`, CI checks | DONE (source patches) | Kotlin compile/unit tests **BLOCKED** locally (no Android SDK/NDK/Maven); see Blockers |
| **Milestone B — Landing Page & Docs Site** | Zero-dependency responsive landing page + 17-section docs portal generated from `brand/brand.config.json`, dark/light theme, copy-code, search | DONE | Tested via `node --test site/test/site.test.mjs` |
| **Milestone C — Workflow Orchestrator** | `orchestrator/`: planner, policy engine, approval binding, stale-screen verifier, caller-scoped idempotency, redacted audit logger, Streamable HTTP MCP client, CLI, stdio MCP gateway | DONE | Tested via `node --test orchestrator/test/*.test.mjs` (mock Streamable HTTP server) |
| **Milestone D — Reliability & CI** | Automated Node test suites for orchestrator, site, and brand integrity; `.github/workflows/ci.yml` platform job | DONE (Node tests) | Android Gradle `:app:test` / `:e2e-tests` pending Android SDK + Podman |
| **Milestone E — Release Prep** | Changelog, `README.md`, config templates, verified local setup guide, known limitations | DONE | Ready for user review before committing/pushing |

## Changelog — `1.14.0-droidpilot.1` (Unreleased, Branch `feat/droidpilot-platform`)

### Added
- Centralized identity: `brand/brand.config.json` and `BrandConfig.kt` (owner: Badhusha K, upstream preserved: Daniele Salvatore Albano).
- `NOTICE.md` separating upstream GPLv3+ work from DroidPilot MCP modifications.
- **Intelligent Phone Workflow Orchestrator** (`orchestrator/`):
  - Natural-language planner supporting 10 everyday workflows.
  - Server-side policy engine (read-only default, risk tiers, banking/auth/self-UI denylist).
  - Payload-bound single-use approval manager (CSPRNG ID, SHA-256 hash lock, TTL, cancel).
  - Postcondition verifier & stale-screen fingerprint detector.
  - Caller-scoped idempotency store & bounded read-only retry rules.
  - Redacted JSONL audit timeline & evidence-backed execution reports.
  - Streamable HTTP MCP client (`2025-03-26`), CLI, and stdio MCP gateway.
- **Landing Page & Documentation Portal** (`site/`): zero-dependency static generator with dark/light theme, authentic demo GIFs from `docs/assets/`, 17 doc sections, brand consistency, link checker, and secret scanner.
- Android 12+ `res/xml/data_extraction_rules.xml` disabling cloud backup & device-to-device transfer of app secrets.
- Platform audit, research, architecture, and roadmap documents (`docs/platform/`).

### Changed / Security Hardening
- `ToolPermissionsConfig.OFF_BY_DEFAULT_TOOLS`: expanded from `wake_screen` only to least-privilege defaults (`wake_screen`, `shell_*`, `send_intent`, `open_uri`, `share_file_via_web`, `get_shared_content`, `delete_file`).
- `ServerConfig.blockLocalNetworkDownloads` & `SettingsRepositoryImpl`: default flipped to `true` (SSRF protection on by default).
- `IntentDispatcherImpl`: blocks same-package targets (`context.packageName`) and unsafe URI-grant flags against internal components (fixes `C-3`).
- `ShareReceiverActivity`: enforces `content://` scheme, caps `SEND_MULTIPLE` count (20), handles `SecurityException`/`IllegalArgumentException` (fixes `H-2`).
- `IdempotencyStore`: scopes entries by `(callerId, toolName, key)` using `currentCoroutineContext()[McpCaller]` (fixes `H-4`).
- `McpAuthPlugin` & `McpServer`: supports live auth config snapshot provider so Bearer token rotation takes effect immediately without restart (fixes `M-1`); rejects traversal segments in excluded-prefix check.
- `McpServer` (`/s/{token}`) & `OAuthConsentPage` (`/authorize`): added `X-Content-Type-Options: nosniff`, `Content-Security-Policy` (`sandbox` / `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `Content-Disposition: attachment` for non-inert shared content (fixes `M-2`).
- `UtilityTools.wait_for_node`: stops echoing resolved plaintext pseudonym values on timeout (fixes `H-5`).
- `NotificationProviderImpl`: excludes `context.packageName` notifications from `getNotifications()`, `openNotification()`, `executeAction()`, and `replyToAction()` (fixes `M-12`).
- `ShellCommandAuthorizer`: accepts optional `envs` and `workdir` and refuses allowlist auto-elevation when either is non-empty (fixes `H-7`).
- `OAuthPolicy.isLoopbackRedirect()`: rejects `rawUserInfo != null` and `rawFragment != null` (fixes `L-12`).
- `GithubReleaseChecker`: requires `https://`, host `github.com`, and repo release path prefix from `BrandConfig` (fixes `L-7`).
- `AboutScreen` / `AboutLinks` / `strings.xml`: updated to DroidPilot MCP by Badhusha K with preserved upstream credit to Daniele Salvatore Albano.

## Known Blockers & Next Milestones

- **Local Android build blocker:** `ANDROID_HOME` (SDK `compileSdk = 37`, NDK `27.2.12479018`), Apache Maven (`mvn`), and initialized `vendor/cloudflared` + `vendor/ngrok-java` submodules are not present on this machine, so `:app:assembleGmsDebug` and `:app:testGmsDebugUnitTest` could not be executed here.
- **Upstream free tunnel signing restriction:** Custom/rebuilt DroidPilot APKs cannot enroll with upstream `*.d.arc-tunnel.io`; use Cloudflare Tunnel, ngrok, local/LAN, or a self-hosted `tunneld` instance. (The live Pixel 7a continues running the verified official signed `v1.14.0-gms-release` APK and works seamlessly with `orchestrator/`.)
- **Next milestone (P1):** Install Android SDK + NDK + Maven (or run GitHub Actions CI), update/verify all 410+ `:app` JUnit tests against the new least-privilege defaults, add Tink/AndroidKeyStore envelope encryption for DataStore secrets, add Ktor rate-limiting + body size caps on OAuth endpoints, and add `FLAG_SECURE` / `accessibilityDataSensitive` on `ApprovalActivity` and `ConnectionInfoCard`.
- **Next milestone (P2):** Add multi-device registry in `orchestrator/`, MCP `2025-11-25` Elicitation/Tasks adapters, OCR-assisted screenshot redaction, and OTP/JWT deterministic detectors in `:privacy`.
