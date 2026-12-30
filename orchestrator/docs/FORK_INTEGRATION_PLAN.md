# Fork Integration Plan: `feat/arc-orchestrator-v1` vs `feat/droidpilot-platform`

Verified read-only audit against base commit `d90a13e8` (`origin/main` PR #309). **No push or merge performed yet.**

## Branch Comparison

| Branch | Remote | HEAD | Changed Files vs `d90a13e8` | Primary Contents |
| --- | --- | --- | ---: | --- |
| `feat/droidpilot-platform` | `public` (old URL `404`; confirmed fork target: `wazimBadsha/android-remote-control-mcp.git`) | `e1442f7a` | 48 | DroidPilot branding, Kotlin security hardening (`IdempotencyStore.kt`, `ShellCommandAuthorizer.kt`), `docs/platform/*`, `.github/workflows/ci.yml`, `site/` source (`build-site.mjs`), **Node `.mjs` orchestrator** (`orchestrator/*.mjs`) |
| `feat/arc-orchestrator-v1` | local only | `dfef15d7` | 28 | Zero-dep **Python 3.12 stdlib** orchestrator (`orchestrator/src/*.py`, `workflows/*.json`, `tests/*.py`, `deploy/*`, `docs/*`), `.gitignore` secret/bridge hygiene |

Verified read-only `git merge-tree` dry-runs (zero conflicts):
- `feat/droidpilot-platform` + `feat/arc-orchestrator-v1` → `20e30424` (only `.gitignore` overlaps, auto-merges).
- `origin/main` (`354422f3`) + `feat/droidpilot-platform` (`e1442f7a`) → `bb04f1a1` (5 files auto-merge).
- `origin/main` (`354422f3`) vs `feat/arc-orchestrator-v1` (`dfef15d7`) → **0 overlapping files**.
- Untracked local `site/dist/*` has zero path collision with `feat/droidpilot-platform`'s `site/{scripts,src,test}`.

## Exact File Overlap

- **Total overlapping paths**: **1 file** — **`.gitignore`**.
- Zero overlapping Kotlin/source files. Note `orchestrator/` contains `.mjs` files on `feat/droidpilot-platform` (`package.json`, `approval.mjs`, `audit.mjs`, `cli.mjs`, `mcp-client.mjs`, `mcp-server.mjs`, `orchestrator.mjs`, `planner.mjs`, `policy.mjs`, `verifier.mjs`, `test/orchestrator.test.mjs`) and `.py` files on `feat/arc-orchestrator-v1`.
- Local untracked `site/` in the working tree holds built static output (`site/dist/*`) matching the site portal introduced on `feat/droidpilot-platform` (`31261c2c`).

## Recommended Integration Options (Approval Required Before Any Push/Merge)

1. **Option A — Separate PR branch off `public/feat/droidpilot-platform` (cleanest)**:
   - Keep `public/feat/droidpilot-platform` untouched; cherry-pick `feat/arc-orchestrator-v1` onto `feat/arc-orchestrator-py` (resolve the single `.gitignore` conflict by keeping both entries, keeping `*.local.json`, `mcp-streamable-http.local.json`, `.commander-bridge/`, `!.env.*.example`).
   - Decide whether to relocate the Python suite to `orchestrator-py/` (clean coexistence) or retire the Node `.mjs` prototype so only one maintained orchestrator lives in `orchestrator/`.
2. **Option B — Upstream PR to `origin` (`danielealbano/android-remote-control-mcp`)**:
   - Open `feat/arc-orchestrator-v1` directly against `origin/main` (self-contained inside `orchestrator/` + minimal `.gitignore` hunk, zero Kotlin/brand diffs).

## Hygiene Checklist Before Pushing Either Option

- Rotate phone Bearer token if `mcp-streamable-http.local.json` was ever shared/synced.
- Disable the 5 `android_shell_*` toggles on Pixel 7a MCP Tools so `strict_tool_check=True` passes cleanly.
- Run `python -m unittest discover -s orchestrator/tests -v` (`43/43` OK) and confirm zero secrets in `git diff`.
