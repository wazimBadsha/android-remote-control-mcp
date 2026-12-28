import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const brandPath = path.join(repoRoot, 'brand', 'brand.config.json');
const brand = JSON.parse(fs.readFileSync(brandPath, 'utf8'));

const distDir = path.join(repoRoot, 'site', 'dist');
const docsOutDir = path.join(distDir, 'docs');
const assetsOutDir = path.join(distDir, 'assets');
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(docsOutDir, { recursive: true });
fs.mkdirSync(assetsOutDir, { recursive: true });

// Copy styles & JS
fs.copyFileSync(path.join(repoRoot, 'site', 'src', 'styles.css'), path.join(distDir, 'styles.css'));
fs.copyFileSync(path.join(repoRoot, 'site', 'src', 'app.js'), path.join(distDir, 'app.js'));

// Copy authentic upstream demo GIFs (clearly attributed in footer and captions)
const demoAssets = [
  'demo-reddit-post-small.gif',
  'demo-install-booking-small.gif',
  'demo-flight-search-small.gif',
];
for (const file of demoAssets) {
  const src = path.join(repoRoot, 'docs', 'assets', file);
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, path.join(assetsOutDir, file));
  }
}

const esc = (s) =>
  String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

const codeBlock = (code) =>
  `<div class="code-wrap"><button class="copy-btn" type="button" aria-label="Copy code">Copy</button><pre><code>${esc(code)}</code></pre></div>`;

const header = (prefix) => `
<header class="topbar">
  <div class="container topbar-inner">
    <a class="brand" href="${prefix}index.html">
      <span class="brand-mark" aria-hidden="true">DP</span>
      <span>${esc(brand.productName)}</span>
    </a>
    <nav class="nav" aria-label="Primary navigation">
      <a href="${prefix}index.html#features">Features</a>
      <a href="${prefix}index.html#security">Security</a>
      <a href="${prefix}index.html#clients">AI Clients</a>
      <a href="${prefix}docs/index.html">Docs</a>
      <a href="${esc(brand.owner.github)}" target="_blank" rel="noreferrer">GitHub</a>
      <button class="btn" type="button" data-theme-toggle>Light theme</button>
    </nav>
  </div>
</header>`;

const footer = (prefix) => `
<footer class="footer">
  <div class="container footer-grid">
    <div>
      <strong>${esc(brand.productName)}</strong> v${esc(brand.version)} — Maintained by
      <a href="${esc(brand.owner.portfolio)}" target="_blank" rel="noreferrer">${esc(brand.owner.name)}</a>
      (<a href="mailto:${esc(brand.owner.email)}">${esc(brand.owner.email)}</a>).<br />
      Modified derivative of <a href="${esc(brand.upstream.repo)}" target="_blank" rel="noreferrer">${esc(brand.upstream.name)}</a>
      (${esc(brand.upstream.author)}, GPLv3+). Demo GIFs are from upstream repository.
    </div>
    <div class="footer-links">
      <a href="${prefix}docs/index.html">Docs</a>
      <a href="${esc(brand.owner.github)}" target="_blank" rel="noreferrer">GitHub</a>
      <a href="${esc(brand.owner.linkedin)}" target="_blank" rel="noreferrer">LinkedIn</a>
      <a href="${esc(brand.owner.x)}" target="_blank" rel="noreferrer">X</a>
      <a href="${esc(brand.owner.portfolio)}" target="_blank" rel="noreferrer">Portfolio</a>
    </div>
  </div>
</footer>`;

const landingHtml = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${esc(brand.productName)} — ${esc(brand.tagline)}</title>
  <meta name="description" content="${esc(brand.description)}" />
  <link rel="stylesheet" href="styles.css" />
</head>
<body>
${header('')}
<main>
  <section class="hero" style="border-top:0;">
    <div class="container hero-grid">
      <div>
        <span class="pill">v${esc(brand.version)} · MCP Streamable HTTP · GPLv3+</span>
        <h1>Control Android with AI — safely, verifiably, on your terms.</h1>
        <p class="lead">${esc(brand.description)}</p>
        <div class="cta-row">
          <a class="btn btn-primary" href="docs/index.html#installation">Get Started</a>
          <a class="btn" href="docs/index.html#workflows">Explore Orchestrator</a>
          <a class="btn" href="${esc(brand.owner.github)}" target="_blank" rel="noreferrer">Owner GitHub</a>
        </div>
        <div class="callout">
          <strong>Honest tunnel note:</strong> Upstream's free E2E HTTPS tunnel accepts only official signed upstream releases. Self-built ${esc(brand.shortName)} APKs use Cloudflare Tunnel, ngrok, local/LAN, or a self-hosted <code>tunneld</code>.
        </div>
      </div>
      <div class="demo-card" aria-label="Authentic upstream demonstration animations">
        <div class="demo-grid">
          <img src="assets/demo-reddit-post-small.gif" alt="Demo: posting on Reddit via MCP" />
          <img src="assets/demo-install-booking-small.gif" alt="Demo: installing Booking app via MCP" />
          <img src="assets/demo-flight-search-small.gif" alt="Demo: Skyscanner flight search via MCP" />
        </div>
        <p class="demo-caption">Authentic demonstrations from the upstream Android Remote Control MCP runtime (no fabricated mockups).</p>
      </div>
    </div>
  </section>

  <section id="features">
    <div class="container">
      <h2>Built for Real Everyday Delegation</h2>
      <p class="section-sub">Pair the on-device Kotlin/Ktor MCP server with the zero-dependency Workflow Orchestrator so every action is planned, policy-checked, approved when consequential, and verified.</p>
      <div class="grid-3">
        <article class="card">
          <span class="tag tag-ok">Orchestrator</span>
          <h3>Plan → Approve → Verify</h3>
          <p>Decomposes natural-language tasks across 10 everyday workflows with SHA-256 payload-bound approvals, stale-UI detection, and redacted audit reports.</p>
        </article>
        <article class="card">
          <span class="tag">Least Privilege</span>
          <h3>Read-Only Default Policy</h3>
          <p>High-blast-radius tools (shell, raw intents, delete, web share, wake) ship off by default; banking, authenticator, and self-UI packages are denylisted.</p>
        </article>
        <article class="card">
          <span class="tag">MCP Native</span>
          <h3>On-Device Streamable HTTP</h3>
          <p>Runs directly on Android 13+ with compact multi-window Accessibility trees, annotated screenshots, Bearer auth, and self-contained OAuth 2.1 + CIMD.</p>
        </article>
        <article class="card">
          <span class="tag tag-warn">Hardened</span>
          <h3>Security Fixes Applied</h3>
          <p>Same-package intent blocking, <code>content://</code> share validation, caller-scoped idempotency, live Bearer rotation, CSP/nosniff headers, and SSRF defaults.</p>
        </article>
        <article class="card">
          <span class="tag">Privacy Mode</span>
          <h3>On-Device PII Redaction</h3>
          <p>Fail-closed deterministic and ONNX model redaction with pinned SHA-256 verification and bounding-box screenshot masking.</p>
        </article>
        <article class="card">
          <span class="tag">Zero Lock-In</span>
          <h3>Centralized Identity</h3>
          <p>Configure product name, links, defaults, and upstream attribution from a single <code>brand/brand.config.json</code> file.</p>
        </article>
      </div>
    </div>
  </section>

  <section id="security">
    <div class="container">
      <h2>Architecture &amp; Safety Guarantees</h2>
      <p class="section-sub">Prompt warnings alone cannot stop indirect prompt injection. Safety is enforced structurally at the policy, approval, and runtime boundaries.</p>
      <div class="card" style="overflow-x:auto;">
        <svg viewBox="0 0 920 190" role="img" aria-label="DroidPilot MCP architecture diagram" style="width:100%;height:auto;display:block;">
          <rect x="10" y="45" width="165" height="100" rx="12" fill="var(--bg-elev)" stroke="var(--border)" stroke-width="2"/>
          <text x="92" y="88" text-anchor="middle" fill="var(--text)" font-size="14" font-weight="700">AI Clients</text>
          <text x="92" y="110" text-anchor="middle" fill="var(--muted)" font-size="11">ChatGPT · Claude · Gemini</text>
          <text x="92" y="126" text-anchor="middle" fill="var(--muted)" font-size="11">Kimi · CLI · Cloud</text>

          <line x1="175" y1="95" x2="235" y2="95" stroke="var(--accent)" stroke-width="2.5"/>
          <rect x="235" y="25" width="235" height="140" rx="12" fill="var(--bg-elev)" stroke="var(--accent)" stroke-width="2"/>
          <text x="352" y="55" text-anchor="middle" fill="var(--accent)" font-size="13" font-weight="700">Workflow Orchestrator</text>
          <text x="352" y="78" text-anchor="middle" fill="var(--text)" font-size="11">Planner · Policy · Denylist</text>
          <text x="352" y="98" text-anchor="middle" fill="var(--text)" font-size="11">SHA-256 Approval Binding</text>
          <text x="352" y="118" text-anchor="middle" fill="var(--text)" font-size="11">Idempotency · Stale-UI Check</text>
          <text x="352" y="138" text-anchor="middle" fill="var(--muted)" font-size="11">Redacted JSONL Audit Log</text>

          <line x1="470" y1="95" x2="530" y2="95" stroke="var(--ok)" stroke-width="2.5"/>
          <rect x="530" y="45" width="160" height="100" rx="12" fill="var(--bg-elev)" stroke="var(--border)" stroke-width="2"/>
          <text x="610" y="88" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">HTTPS Tunnel</text>
          <text x="610" y="110" text-anchor="middle" fill="var(--muted)" font-size="11">arc-tunnel (signed) /</text>
          <text x="610" y="126" text-anchor="middle" fill="var(--muted)" font-size="11">Cloudflare / ngrok / LAN</text>

          <line x1="690" y1="95" x2="735" y2="95" stroke="var(--accent)" stroke-width="2.5"/>
          <rect x="735" y="25" width="175" height="140" rx="12" fill="var(--bg-elev)" stroke="var(--border)" stroke-width="2"/>
          <text x="822" y="55" text-anchor="middle" fill="var(--ok)" font-size="13" font-weight="700">Android Device</text>
          <text x="822" y="78" text-anchor="middle" fill="var(--text)" font-size="11">Ktor MCP + OAuth 2.1</text>
          <text x="822" y="98" text-anchor="middle" fill="var(--text)" font-size="11">Live Bearer Snapshot</text>
          <text x="822" y="118" text-anchor="middle" fill="var(--text)" font-size="11">Privacy Mode (:privacy)</text>
          <text x="822" y="138" text-anchor="middle" fill="var(--muted)" font-size="11">Accessibility Service</text>
        </svg>
      </div>
    </div>
  </section>

  <section id="clients">
    <div class="container">
      <h2>Supported AI Clients</h2>
      <p class="section-sub">Capabilities vary by provider. Use OAuth 2.1 for browser-hosted assistants and gitignored Bearer configs for local or cloud agents.</p>
      <table>
        <thead><tr><th>Client</th><th>Auth</th><th>Setup Summary</th><th>Notes</th></tr></thead>
        <tbody>
          <tr><td><strong>ChatGPT</strong></td><td>OAuth 2.1 + PKCE</td><td><code>chatgpt.com/plugins</code> → Add custom MCP server</td><td>Add in browser; works in mobile app after approval.</td></tr>
          <tr><td><strong>Gemini</strong></td><td>OAuth 2.1 + PKCE</td><td><code>gemini.google.com/customize/connectors</code> → Custom</td><td>Personal 18+ account, English UI, Gemini History ON.</td></tr>
          <tr><td><strong>Claude.ai</strong></td><td>OAuth 2.1 + CIMD</td><td><code>claude.ai/plugins</code> → Add custom connector</td><td>2-digit match code approved on phone.</td></tr>
          <tr><td><strong>Kimi</strong></td><td>OAuth 2.1</td><td>Kimi Work Plugin Builder</td><td>Documented upstream; untested on real account here.</td></tr>
          <tr><td><strong>Gemini CLI / Claude Code / Cursor</strong></td><td>Bearer / Stdio</td><td><code>node orchestrator/src/cli.mjs mcp-stdio</code></td><td>Wraps device calls with policy, approvals, and verification.</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <section id="quickstart">
    <div class="container">
      <h2>Quick Start</h2>
      ${codeBlock(`# 1. Run orchestrator tests (local mock Streamable HTTP server — zero phone mutations)\nnode --test orchestrator/test/*.test.mjs\n\n# 2. Preview a workflow execution plan\nnode orchestrator/src/cli.mjs plan "Review WhatsApp messages, draft replies, and check calendar conflicts"\n\n# 3. Verify your live Android MCP endpoint (never commit secrets)\n$env:ARC_MCP_TUNNEL_URL = "https://<your-tunnel-host>"\n$env:ARC_MCP_BEARER_TOKEN = "<your-rotated-token>"\nnode orchestrator/src/cli.mjs mcp-health`)}
    </div>
  </section>
</main>
${footer('')}
<script src="app.js"></script>
</body>
</html>
`;

const docSections = [
  {
    id: 'introduction',
    title: '1. Introduction & Product Overview',
    body: `<p><strong>${esc(brand.productName)}</strong> transforms Android Remote Control MCP into an independently branded, least-privilege, workflow-orchestrated Android AI control platform maintained by <strong>${esc(brand.owner.name)}</strong>. Upstream attribution to ${esc(brand.upstream.author)} and GNU GPLv3+ license terms are strictly preserved in <code>LICENSE.md</code> and <code>NOTICE.md</code>.</p>`,
  },
  {
    id: 'architecture',
    title: '2. Architecture',
    body: `<p>The platform separates responsibilities into four layers: (1) on-device Kotlin/Ktor MCP server &amp; Accessibility runtime (<code>app/</code>), (2) pure-JVM Privacy Mode engine (<code>privacy/</code>), (3) zero-dependency Intelligent Phone Workflow Orchestrator (<code>orchestrator/</code>), and (4) static Landing Page &amp; Docs generator (<code>site/</code>) fed by <code>brand/brand.config.json</code>.</p><p>See <code>docs/platform/ARCHITECTURE.md</code> for full Mermaid diagrams and invariants.</p>`,
  },
  {
    id: 'installation',
    title: '3. Installation',
    body: `<p>Install <strong>JDK 17+</strong>, <strong>Android SDK Platform-Tools (<code>adb</code>)</strong>, and <strong>Node.js 20+</strong> (tested with Node <code>24.20.0</code>). For the upstream free E2E tunnel, install the official signed release APK via <code>adb install -r</code>. Building custom APKs additionally requires Android SDK 37, NDK 27.2.12479018, Go, Rust 1.85+, and Maven.</p>`,
  },
  {
    id: 'android-setup',
    title: '4. Android Device Setup',
    body: `<ol><li>Enable <strong>Developer options → USB debugging</strong> and verify <code>adb devices</code> reports <code>device</code>.</li><li>Install the APK via <code>adb install -r</code> (skips Play Protect / Restricted Settings).</li><li>Manually enable the <strong>Accessibility Service</strong>. Never auto-bypass Android permission dialogs.</li><li>Keep <strong>Notification Access</strong> OFF unless explicitly needed (exposes OTP previews).</li><li>Enable <strong>Privacy Mode</strong> and <strong>Auto-stop after inactivity</strong>.</li></ol>`,
  },
  {
    id: 'mcp-server-setup',
    title: '5. MCP Server Setup',
    body: `<p>Open the app's <strong>Server</strong> tab, verify binding address is <code>127.0.0.1:8080</code> (default), review <strong>Settings → MCP Tools</strong> so only screen read, tap, type, and open-app are enabled, then tap <strong>Start</strong> next to <strong>MCP Server</strong>.</p>`,
  },
  {
    id: 'ai-clients',
    title: '6. AI Client Integrations',
    body: `<p><strong>ChatGPT:</strong> open <code>chatgpt.com/plugins</code> → Add custom MCP server → paste <code>&lt;TUNNEL_URL&gt;/mcp</code> → keep OAuth → approve 2-digit code on phone.<br /><strong>Gemini:</strong> open <code>gemini.google.com/customize/connectors</code> → Custom → paste URL → Agree &amp; continue → approve 2-digit code.<br /><strong>Gemini CLI / Claude Code / Cursor:</strong> use a gitignored copy of <code>mcp-streamable-http.template.json</code> (with <code>httpUrl</code> for Gemini CLI) or attach the stdio orchestrator:</p>${codeBlock(`node orchestrator/src/cli.mjs mcp-stdio`)}`,
  },
  {
    id: 'auth-remote',
    title: '7. Authentication & Remote Connectivity',
    body: `<p>The server supports dual-accept authentication: static Bearer token (constant-time SHA-256 compare) and self-contained OAuth 2.1 (HS256-pinned JWT, single-use 60s PKCE-S256 codes, CIMD SSRF guards). In DroidPilot source, Bearer token rotation takes effect immediately via a live auth config snapshot in <code>McpServer</code>. Custom builds use Cloudflare Tunnel, ngrok, local/LAN, or self-hosted <code>tunneld</code>.</p>`,
  },
  {
    id: 'security-permissions',
    title: '8. Security & Permissions',
    body: `<p>Accessibility control is a full-device trust boundary — always run least-privilege tools. DroidPilot patches harden fresh-install defaults (<code>OFF_BY_DEFAULT_TOOLS</code> disables shell, intents, URI opening, web sharing, shared content, delete, and wake), block same-package <code>send_intent</code> bypasses, restrict <code>ShareReceiverActivity</code> to <code>content://</code>, scope <code>IdempotencyStore</code> by caller, add <code>nosniff</code>/<code>CSP</code> headers on <code>/s/{token}</code> and <code>/authorize</code>, enable <code>blockLocalNetworkDownloads = true</code> by default, and add <code>data_extraction_rules.xml</code>.</p><p>Note: Privacy Mode reports <code>NAMES</code> recall at <strong>0.8%</strong> and misses read-only OTPs — treat it as best-effort.</p>`,
  },
  {
    id: 'configuration',
    title: '9. Configuration Reference',
    body: `<table><thead><tr><th>Key / File</th><th>Default</th><th>Purpose</th></tr></thead><tbody><tr><td><code>brand/brand.config.json</code></td><td>DroidPilot MCP</td><td>Single source of truth for identity, links, defaults, upstream credit.</td></tr><tr><td><code>ARC_MCP_TUNNEL_URL</code></td><td>(unset)</td><td>Runtime tunnel base URL for CLI &amp; orchestrator (never commit).</td></tr><tr><td><code>ARC_MCP_BEARER_TOKEN</code></td><td>(unset)</td><td>Runtime Bearer token for CLI &amp; orchestrator (never commit).</td></tr><tr><td><code>blockLocalNetworkDownloads</code></td><td><code>true</code> (patched)</td><td>Blocks loopback/RFC 1918/metadata SSRF in <code>download_from_url</code>.</td></tr><tr><td><code>OFF_BY_DEFAULT_TOOLS</code></td><td>11 tools</td><td>Requires explicit opt-in for shell, intent, web share, delete, wake.</td></tr></tbody></table>`,
  },
  {
    id: 'tool-reference',
    title: '10. Tool Reference',
    body: `<p>The Android server exposes 98 tools across 19 categories documented in <code>docs/tools/</code> (screen introspection, system/touch/gesture/node actions, text input, utilities, apps, files, sharing, camera, intents, notifications, location, shell, contacts, calls, SMS, calendar). The stdio orchestrator adds 5 high-level tools: <code>workflow_plan</code>, <code>workflow_approve</code>, <code>workflow_execute</code>, <code>workflow_cancel</code>, and <code>workflow_report</code>.</p>`,
  },
  {
    id: 'workflows',
    title: '11. Workflow Examples',
    body: `<p>Supported workflow templates in <code>orchestrator/src/planner.mjs</code>: message triage (draft-only), calendar conflict check, cross-app research, mobile form pre-fill, daily briefing, UI QA testing, settings assistance, intelligent cleanup, desktop-to-phone continuity, and knowledge capture.</p>${codeBlock(`node orchestrator/src/cli.mjs workflows\nnode orchestrator/src/cli.mjs plan "Compare hotel prices across open apps and summarize"`)}`,
  },
  {
    id: 'troubleshooting',
    title: '12. Troubleshooting',
    body: `<ul><li><strong><code>adb</code> not recognized:</strong> Open a new PowerShell window after <code>winget install Google.PlatformTools</code> so User <code>PATH</code> reloads.</li><li><strong>Pixel shows <code>PID_4EE1</code> but empty <code>adb devices</code>:</strong> Toggle <strong>USB debugging</strong> ON in Developer options and approve the RSA prompt.</li><li><strong>TLS handshake error on <code>verify-mcp.ps1</code>:</strong> Confirm <strong>MCP Server</strong> is tapped <strong>Start</strong> (green dot) on the phone.</li><li><strong>Free E2E tunnel rejected:</strong> Only upstream signed release APKs are accepted by <code>arc-tunnel.io</code>; custom builds must use Cloudflare/ngrok/LAN.</li></ul>`,
  },
  {
    id: 'development',
    title: '13. Development Guide',
    body: `<p>Edit branding once in <code>brand/brand.config.json</code> and <code>BrandConfig.kt</code>. Keep changes modular across <code>app/</code>, <code>privacy/</code>, <code>orchestrator/</code>, and <code>site/</code>. Never commit tokens, <code>.env</code>, or <code>*.local.json</code>.</p>`,
  },
  {
    id: 'testing',
    title: '14. Testing Guide',
    body: `${codeBlock(`# Orchestrator & site tests (runs locally with Node.js 20+)\nnode --test orchestrator/test/*.test.mjs\nnode site/scripts/build-site.mjs && node --test site/test/site.test.mjs\n\n# Pure-JVM Privacy Mode tests (runs without Android SDK)\n.\\gradlew.bat :privacy:test --no-daemon`)}<p>Android <code>:app:testGmsDebugUnitTest</code> and <code>:e2e-tests</code> require Android SDK 37 (+ Podman/Redroid for E2E).</p>`,
  },
  {
    id: 'deployment',
    title: '15. Deployment Guide',
    body: `<p>Deploy the static docs/landing portal by publishing <code>site/dist/</code> to GitHub Pages, Vercel, or Cloudflare Pages (output directory <code>site/dist</code>, build command <code>node site/scripts/build-site.mjs</code>). Android APK releases require your own signing keystore (<code>keystore.properties</code>, never committed) and Cloudflare/ngrok or self-hosted <code>tunneld</code>.</p>`,
  },
  {
    id: 'faq',
    title: '16. Frequently Asked Questions',
    body: `<p><strong>Can I use upstream's free E2E tunnel with a custom APK?</strong> No — upstream rejects self-built binaries by design.<br /><strong>Does this replace human judgment?</strong> No — drafts, sends, deletes, and sensitive changes require explicit payload-bound approval.<br /><strong>Is upstream code properly credited?</strong> Yes — full GPLv3+ license, copyright headers, and <code>NOTICE.md</code> are preserved.</p>`,
  },
  {
    id: 'roadmap-changelog',
    title: '17. Roadmap & Changelog',
    body: `<p>Current branch: <code>feat/droidpilot-platform</code> (<code>v${esc(brand.version)}</code>). Next milestones: verify all 410+ <code>:app</code> unit tests with Android SDK 37, add Tink/Keystore envelope encryption for DataStore secrets, add Ktor rate limiting on OAuth endpoints, add <code>FLAG_SECURE</code> / <code>accessibilityDataSensitive</code> on approval/token UI, and add multi-device orchestration routing. Full details in <code>docs/platform/ROADMAP.md</code>.</p>`,
  },
];

const tocHtml = docSections
  .map((s) => `<li><a href="#${s.id}">${esc(s.title)}</a></li>`)
  .join('\n');

const sectionsHtml = docSections
  .map((s) => `<article class="doc-section" id="${s.id}"><h2>${esc(s.title)}</h2>${s.body}</article>`)
  .join('\n');

const docsHtml = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Documentation — ${esc(brand.productName)}</title>
  <meta name="description" content="Complete documentation for ${esc(brand.productName)}." />
  <link rel="stylesheet" href="../styles.css" />
</head>
<body>
${header('../')}
<main class="container docs-layout">
  <aside class="sidebar" aria-label="Documentation table of contents">
    <input id="docs-search" class="search-input" type="search" placeholder="Filter documentation..." aria-label="Filter documentation" />
    <ul class="toc-list">
      ${tocHtml}
    </ul>
  </aside>
  <div>
    <h1 style="font-size:2rem;margin-top:0;">${esc(brand.productName)} Documentation</h1>
    <p class="lead" style="margin-bottom:1.5rem;">Verified against repository implementation (<code>v${esc(brand.version)}</code>). Maintainer: ${esc(brand.owner.name)}.</p>
    ${sectionsHtml}
  </div>
</main>
${footer('../')}
<script src="../app.js"></script>
</body>
</html>
`;

fs.writeFileSync(path.join(distDir, 'index.html'), landingHtml, 'utf8');
fs.writeFileSync(path.join(docsOutDir, 'index.html'), docsHtml, 'utf8');
console.log(`Built ${brand.productName} site into ${distDir} (${docSections.length} doc sections, ${demoAssets.length} demo assets).`);
