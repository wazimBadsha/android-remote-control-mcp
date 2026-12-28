# Phase 1 — Existing Repository Audit (`android-remote-control-mcp`)

- **Audit date:** 2026-12-29
- **Audited commit:** `d90a13e8` (`edge`, ahead of `v1.14.0` release tag)
- **Feature branch created:** `feat/droidpilot-platform`
- **Local baseline environment:**
  - `git` `2.56.1.windows.1`, OpenJDK Temurin `17.0.21.1+2` (`JAVA_HOME` set), `adb` `37.0.4-17106620`, `node` `v24.20.0`, `python` `3.12.10` (`python3` points to Windows Store alias), `go` `1.27.5`, `rustc` `1.100.1`, `docker` installed.
  - **Missing local build tools:** `ANDROID_HOME` (Android SDK `compileSdk = 37`, NDK `27.2.12479018`), Apache Maven (`mvn`), `bun`, `podman`.
  - **Submodules:** `vendor/cloudflared` and `vendor/ngrok-java` are uninitialized in this checkout.
  - **Connected device:** Pixel 7a (`lynx`, Android 17, `arm64-v8a`) running official signed `v1.14.0-gms-release` (`com.danielealbano.androidremotecontrolmcp`).
- **Live MCP initialization fact-check:** The earlier successful MCP `initialize` (`protocolVersion: "2025-03-26"`, `serverInfo: android-remote-control-mcp v1.14.0`) ran over the **upstream Free E2E `arc-tunnel`** (`*.d.arc-tunnel.io`), **not** Cloudflare Tunnel. No tunnel URLs or tokens are recorded here.

---

## 1. Existing Architecture Diagram

```mermaid
flowchart TB
    AI["AI Clients (ChatGPT, Claude, Gemini, Kimi, CLI)"]
    AI -->|"Streamable HTTP POST /mcp + OAuth/Bearer"| Tunnel["Tunnels: arc-tunnel (signed-only) | cloudflared | ngrok | LAN"]
    Tunnel --> McpSvc["McpServerService (Foreground Service)"]

    subgraph Phone["Android Device (com.danielealbano.androidremotecontrolmcp)"]
        McpSvc --> Ktor["Ktor Netty :8080 (127.0.0.1 default)"]
        Ktor --> Auth["McpAuthPlugin (Bearer OR OAuth HS256 JWT)"]
        Ktor --> OAuth["OAuth 2.1 Server (/register, /authorize, /token, CIMD)"]
        Ktor --> Share["/s/{token} Ephemeral File Links"]
        Ktor --> SDK["MCP Kotlin SDK 0.15.0 (Stateless POST-only JSON)"]
        SDK --> Tools["98 Registered Tools across 19 categories"]
        Tools --> A11y["McpAccessibilityService (Multi-window UI + screenshots)"]
        Tools --> Notif["McpNotificationListenerService"]
        Tools --> Providers["Storage/SAF, CameraX, Location, Contacts, Calls, SMS, Calendar, Intents, Apps"]
        Tools --> Shell["ShellProcessManager (app sh | Shizuku | su)"]
        Tools --> Privacy["Privacy Mode (:privacy JVM + ONNX int8 model)"]
        UI["MainActivity (Jetpack Compose + Hilt)"] --> DS["Preferences DataStore + oauth_clients"]
    end
```

---

## 2. Component & Dependency Inventory

| Module / Directory | Role | Stack | Test Files |
| :--- | :--- | :--- | ---: |
| `:app` | Android app, Ktor MCP server, OAuth 2.1 server, tunnels, UI, 19 tool groups | AGP `9.3.2`, Kotlin `2.4.10`, Compose BOM `2026.08.00`, Ktor `3.6.0`, Netty `4.2.19.Final`, OkHttp `5.5.0`, MCP SDK `0.15.0`, Hilt `2.60.1`, Coil `3.5.0`, `java-jwt 4.6.0`, BouncyCastle `1.86` | 410 |
| `:privacy` | Pure-JVM PII detection core (deterministic + ONNX NER tokenizer/decoder) | Kotlin JVM, `kotlinx-serialization`, `libphonenumber 9.0.38`, `onnxruntime 1.29.0` (`compileOnly`) | 26 |
| `:privacy-benchmark` | Offline effectiveness benchmark CLI | Kotlin JVM | — |
| `:compose-test-app` | Fixture Android app for UI automation tests | Jetpack Compose | — |
| `:e2e-tests` | Containerized E2E test suite (Redroid + Podman) | Testcontainers `2.0.5`, JUnit 6 | 55 |
| `channel-plugin/` | Companion event-channel plugin | TypeScript / Bun | 1 |
| `docs/` | Markdown documentation (synced to Starlight on `gh-pages` branch via `.github/actions/build-docs-site`) | Markdown + Starlight (`gh-pages`) | — |
| `vendor/` | Uninitialized submodules: `cloudflared` (Go) and `ngrok-java` (Rust/Maven/JNI) | Go `1.27.3` (CI), Rust `1.85+` | — |

---

## 3. Existing Feature Inventory (Preserve)

- **On-device MCP server** (`McpServer.kt`, `McpStatelessTransport.kt`): stateless Streamable HTTP `POST /mcp` (`2025-03-26`, JSON responses, per-request Netty channel cancellation, `InFlightToolCalls` scoped by SHA-256 of credential).
- **Dual auth & self-contained OAuth 2.1** (`BearerTokenAuth.kt`, `mcp/oauth/*`): constant-time Bearer token compare, HS256-pinned JWTs with `typ` separation, single-use 60s PKCE-S256 codes, strict hosted redirect allowlists (Claude, ChatGPT, Gemini, Kimi), CIMD SSRF-guarded downloads, on-device 2-digit approval code.
- **Multi-window Accessibility engine** (`McpAccessibilityService.kt`, `AccessibilityTreeParser.kt`, `CompactTreeFormatter.kt`, `ToolCallIndicatorController.kt`): compact token-efficient screen tree, annotated screenshots, per-node cropped screenshots, overlay kept attached with alpha toggle to avoid node-ID churn.
- **Tunnels**: upstream Free E2E `arc-tunnel` (hardware `AndroidKeyStore` EC P-256 keys, TLS terminated on device), Cloudflare Tunnel (`libcloudflared.so`), ngrok (`ngrok-java` JNI).
- **Privacy Mode** (`:privacy` module): fail-closed when ONNX model is missing, pinned Hugging Face commit SHA + SHA-256 verification, bounding-box screenshot redaction, pseudonym substitution with `StrictArguments` on write paths.
- **Optional Event Channel**: pushes notification/SMS/call/Wi-Fi/geofence events to a configured endpoint (off by default).
- **98 tools** across 19 categories (screen, system, touch, gestures, node actions, text input, utilities, files, sharing, apps, camera, intents, notifications, location, shell, contacts, calls, SMS, calendar), plus headless `DUMP`-gated ADB setup (`AdbConfigReceiver`).
- **18 translations** and extensive JUnit/MockK/Turbine unit test coverage (410 app test files, 26 privacy test files).

---

## 4. Security & Privacy Assessment (Summary of Verified Code Findings)

Full line-referenced audit was produced prior to transformation (`security_review_arc_mcp.md`). Top findings addressed or tracked:

| Severity | Finding | Exact Code Location |
| :--- | :--- | :--- |
| Critical | Accessibility = no sandbox against self-UI, banking, or authenticator apps; no `FLAG_SECURE` / `accessibilityDataSensitive` | `McpAccessibilityService.kt`, `ConnectionInfoCard.kt:287,311`, `ApprovalScreen.kt:221` |
| Critical | `OFF_BY_DEFAULT_TOOLS` only disables `wake_screen`; shell, intents, files, sharing, clipboard start ON | `data/model/ToolPermissionsConfig.kt:42` |
| Critical | `send_intent` same-UID bypass reaches `exported="false"` / `DUMP`-gated receivers (`AdbConfigReceiver`, `ElevationApprovalReceiver`, `WakeScreenActivity`) | `services/intents/IntentDispatcherImpl.kt:26-86,287-291` |
| High | No rate limiting / body-size caps on `/register`, `/authorize`, `/token`, `/mcp`; `PendingAuthorizeStore` eviction leak | `mcp/McpServer.kt:300-375`, `mcp/oauth/OAuthRoutes.kt:67-180`, `OAuthRouteSupport.kt:47-72` |
| High | Exported `ShareReceiverActivity` allows confused-deputy `file://` URI reads | `ui/ShareReceiverActivity.kt:85,91,119-126` |
| High | Secrets stored plaintext in Preferences DataStore and `filesDir/mcp_keystore_password` | `SettingsRepositoryImpl.kt:56-81`, `CertificateManager.kt:191-201` |
| High | `IdempotencyStore` omits `McpCaller.id`, allowing cross-client result disclosure / DoS | `mcp/IdempotencyStore.kt:67-70` |
| High | `wait_for_node` echoes resolved plaintext pseudonym value in timeout message | `mcp/tools/UtilityTools.kt:231,302` |
| High | `CredentialDetector` misses read-only OTPs/JWTs/tokens; benchmark shows `NAMES` at **0.8%** | `CredentialDetector.kt:20-23`, `PrivacySettingsScreen.kt:447` |
| High | `ShellCommandAuthorizer` ignores `envs`/`workdir`; `blockLocalNetworkDownloads` defaults `false` | `ShellCommandAuthorizer.kt:50-71`, `ServerConfig.kt:86` |
| Medium | Bearer token rotation ignored until server restart | `mcp/auth/BearerTokenAuth.kt:83-88`, `McpServer.kt:319-327` |
| Medium | `/s/{token}` missing `nosniff`/`CSP: sandbox`/`attachment`; `/authorize` missing `frame-ancestors 'none'` | `McpServer.kt:346-354`, `OAuthConsentPage.kt:22-41` |
| Medium | `NotificationProviderImpl.getNotifications()` leaks ARC MCP's own approval notifications | `NotificationProviderImpl.kt:25-43` |
| Medium | `arc-tunnel` dial-back allows `use_https: false`, lacks CRLF check on `X-Dial-Token`; CT monitor is 1%/fail-open | `ArcTunnelWire.kt:121`, `ArcTunnelDialBack.kt:105-159`, `ArcTunnelCtMonitor.kt:29-39` |
| Medium | Missing `dataExtractionRules` for Android 12+ D2D transfer; global `usesCleartextTraffic="true"` | `AndroidManifest.xml:89,95` |

---

## 5. UX, Usability & Technical Debt Assessment

- **Strengths:** Polished Compose Material 3 settings UI, "Register with" deep-link cards for ChatGPT/Claude/Gemini, live server log panel, clear per-tool toggles, accessible semantics (`contentDescription`, live regions).
- **Gaps & Debt:**
  - Branding strings and links are scattered across `strings.xml`, `AboutLinks.kt`, `AboutScreen.kt`, `GithubReleaseChecker.kt`, `README.md`, and `.github/FUNDING.yml`.
  - Landing page / docs live on a separate `gh-pages` branch with external Playwright dependencies — contributors cloning `main` don't get a local landing page or built docs portal out of the box.
  - No higher-level **workflow planning / verification layer** — every MCP client must manually compose raw tap/type/screenshot loops with no structured plan preview, payload-bound approval, or postcondition evidence report.
  - `isMinifyEnabled = false` on release builds; `targetSdk = 34` trails `compileSdk = 37`; `buildscript` pins BouncyCastle `1.85` while `allprojects` pins `1.86`.
  - Upstream `ngrok-java` CI cache key omits Java source paths and toolchain versions; `cloudflared` binary downloaded without checksum in CI.
  - Upstream build requires **3 extra toolchains** (Android NDK + Go + Rust + Maven) just to compile `vendor/` submodules.

---

## 6. Missing Features & Prioritized Improvement Roadmap

1. **P0 (Implemented in this branch):** Centralized branding (`brand/brand.config.json`, `BrandConfig.kt`), least-privilege tool defaults, `send_intent` self-package block, `ShareReceiverActivity` `content://`-only guard, `data_extraction_rules.xml`, `IdempotencyStore` caller scoping, live Bearer token auth snapshot, `/s/{token}` & `/authorize` security headers, `wait_for_node` echo fix, own-notification filtering, `ShellCommandAuthorizer` `envs`/`workdir` guard, `blockLocalNetworkDownloads = true`, `GithubReleaseChecker` host pinning, `isLoopbackRedirect` userinfo/fragment rejection.
2. **P0 (Implemented in this branch):** **Intelligent Phone Workflow Orchestrator** (`orchestrator/`) with policy engine, planner, cryptographic approval binding, stale-screen detector, postcondition verifier, redacted JSONL audit timeline, Streamable HTTP client, CLI, and stdio MCP gateway — tested with `node --test`.
3. **P1 (Implemented in this branch):** Zero-dependency **Landing Page & 17-section Docs Portal** (`site/`) powered by `brand/brand.config.json` + automated link/brand/secret validation tests.
4. **P1 (Next — requires Android SDK):** Full Gradle verification + APK build (`:app:testGmsDebugUnitTest`, `ktlintCheck`, `detekt`, `assembleGmsDebug`), Tink/AndroidKeyStore encryption for DataStore secrets, Ktor rate limiting & body caps on OAuth routes, `FLAG_SECURE` + `accessibilityDataSensitive` on `ApprovalActivity`/`ConnectionInfoCard`.
5. **P2 (Next):** Self-hosted `tunneld` deployment guide & automation, multi-device routing registry in `orchestrator/`, MCP `2025-11-25` Elicitation & Tasks alignment, OCR-backed screenshot redaction & OTP/JWT detectors in `:privacy`.
