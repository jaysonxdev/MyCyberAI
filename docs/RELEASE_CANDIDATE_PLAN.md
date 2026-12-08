# Release-candidate plan: A + B + Phase 3 for Kali Studio (t82u, Max track)

**Status: PLAN ONLY. Nothing here was built, installed, copied or run on Kali. No package under `phase2a` was created or modified by this track.**
Every step marked **[APPROVAL]** needs Jayson's explicit, separate approval. The current transferred package stays valid and untouched until an RC passes every gate.

## 1. Baseline (verified read-only in this run)

| Item | Value |
|---|---|
| `integration/milestone-a`, `release/ab-candidate` | `5afbd10` (A+B) |
| `feature/phase3-research-adaptive` | `8482fa5` = `5afbd10` + 6 commits (fast-forward; `git merge-tree` clean) |
| `nightshift/max-audit` | `8482fa5` + this track's commits (tools/tests/docs and one product-adjacent line: `DemoController.deadline`, default 2 s unchanged) |
| Installed on Kali (per the parent) | `kali-release-ab-20261111-222614`, zip SHA-256 `8a83b775c9532e2d895f3f3d52ad6693ee10b8724b58cd805a1086ec927d1f25` |
| Older packages | `kali-release-ab-20261111-213507` zip `ecb473893a2af33445db5dbe01ba72578f2852eb7d92b35ca0532a7bd52ef7de`; `kali-test-package-20261111-180651` zip `e6fea10f7079a8d3869b1b4baa8f3a40393ba6751dcdd996fc310260b4a4e5c0` |

All three zips were re-hashed against their `.zip.sha256` files in this run: identical. They must be re-hashed again after any later step.

## 2. What the current builder does and does not do (`deployment/kali_release_ab/build_release_ab.py`)

- Runs only as a unittest under the strict guard; asserts a clean worktree and **branch == `release/ab-candidate`**; asserts the old package zip hash before and after.
- Starts from the pinned v1 base archive + dependency archive (hash-pinned), overlays tracked `kali_desktop/` and `kali_browser/` files, plus the **import closure of Studio inside `mycyberai/`**, plus `static/markdown.js`. Writes `STUDIO_PACKAGE_INFO.json` with `milestones: [A, B]`.
- Runs the REQUIRED tests from the **extracted tree**: `test_kali_desktop test_learning_studio test_kali_browser test_chat_routing test_kali_cpu_inference test_release_ab_studio` (+ optional `test_lesson_quiz`, Node `learning_studio_ui.cjs`, `node --check`, the installer's import self-check, `bash -n`), a secret/machine-path/weights/log scan, then writes the package folder, `SHA256SUMS.txt`, the outer zip, `.zip.sha256` and a transfer verifier next to it.
- Default output `C:\Users\Jayson\Desktop\phase2a` (env `KALI_PKG_OUT` overrides; `KALI_PKG_DRY=1` writes only a scratch folder). **A dry run into `%TEMP%` is possible but was not done in this run** (it needs a clean checkout on the exact branch, runs several subprocess suites, and the plan does not need its output).

## 3. Gaps between the current builder and an A+B+Phase 3 release (integration findings)

| # | Finding | Evidence | Consequence |
|---|---|---|---|
| I-1 | Phase 3 is **not** in the package | Builder ships only what Studio imports; nothing in `kali_desktop` imports `mycyberai.phase3`; `research_samples/`, `static/phase3-dashboard.js` are never included | A rebuilt package from the Phase 3 branch would be identical to A+B |
| I-2 | Phase 3 has **no Studio route and no Studio panel** | The router is mounted only in `mycyberai/api.py` (Windows server) and `static/index.html`; Studio is `kali_desktop/api.py` + `kali_desktop/ui` with its own desktop token | New work, then review: mount `phase3_router` in `kali_desktop/api.py` behind the existing local-boundary and `X-MyCyberAI-Desktop-Token` checks; a textContent-only panel in `kali_desktop/ui`; ship `research_samples/` (hash-pinned manifest); store `phase3_research.sqlite3` in the Studio data directory |
| I-3 | Phase 3 adaptive reads `learning_workflow_quiz_attempts` (Windows server schema) | `phase3/adaptive.py` checks the table and returns no weak points when it is absent | Studio's `DesktopStore` has `desktop_progress` etc., not that table: weak-point and recommendation panels would be empty on Kali unless an adapter reads Studio's records. `concept_mastery` already works with `DesktopStore` (Studio mounts `cm.router(store)`). Decide: adapter, or document as unavailable |
| I-4 | Builder is pinned to the A+B branch name and metadata | `assert branch == 'release/ab-candidate'`; `milestones: [A, B]`; REQUIRED list has no Phase 3 module | Generalise (branch from an argument validated against an allowlist, milestones from the branch), add Phase 3 modules that run **from the extracted tree** |
| I-5 | Phase 3 tests import the Windows server | `test_phase3_dashboard/security` build the app through `mycyberai.api`, which is deliberately not shipped | Need Studio-hosted equivalents (`TestClient(kali_desktop.api.create_app(...))`) to run in the extracted tree |
| I-6 | `$reviewed` conflict with the Antigravity branch | `git merge-tree max-audit agy` -> only `tools/offline_guard/run_milestone_suites.ps1` | Keep both module lists |
| I-7 | Antigravity changed `question_intent.is_followup` and Phase 3 `check_claim` | `git diff 8482fa5..agy -- mycyberai` touches those two files | This track did not touch either file, so no textual overlap; semantic overlap: x.x reteach plan (`adaptive.reteach_plan` via `question_intent.topic_root`) and claim labels. Re-run the Phase 3 and chat-routing suites after merging both |
| I-8 | Runtime versions differ from the wheelhouse | PC venv: Python 3.12.10, fastapi 0.162.4, pydantic 2.14.3. Package wheelhouse: fastapi 0.162.0, pydantic 2.14.2, pydantic-core 2.50.2 `cp314` manylinux only, target CPython 3.14 | Tests have never run on 3.14 or on the shipped wheel versions. Compile-only check on 3.12/3.13 is clean. First real 3.14 evidence comes on Kali (read-only import check, approval gate G4) |
| I-9 | The default Studio data directory is v1's | `paths.data_directory` = `~/.local/share/mycyberai-desktop`; the A+B installer already tells the user to start with a fresh `XDG_DATA_HOME` | Phase 3 adds a separate SQLite file next to that database; same rule applies (fresh data dir), and rollback = stop using the folder |
| I-10 | Schema across v1 -> A+B -> Phase 3 | v1 -> A+B: additive tables created lazily (`concept_mastery` event log, `message_accuracy`); Studio's `migrate.py` copies with an integrity check. Phase 3: its own file, `PRAGMA user_version=1`, `SchemaTooNew` refuses a newer file, `CREATE ... IF NOT EXISTS` for the same version | No destructive migration anywhere. Downgrade = older code ignores the extra tables/file. A v2 of the Phase 3 schema will need an explicit forward migration (none exists) |

## 4. Build steps (when approved) **[APPROVAL: build]**

All commands run on the Windows PC from a clean worktree on the RC branch (name proposed: `release/abc-candidate`, created from the merged integration branch). No network. Python only through the strict guard.

1. Record state: `git status --porcelain` is empty; `git rev-parse HEAD`; Ollama `server.log` `/api/chat` count; SHA-256 of the three zips (must equal the table in section 1).
2. Prerequisite code (not part of the build): I-2/I-3/I-4/I-5 implemented, reviewed, tested; `docs/PHASE3_*` updated for Studio.
3. Full offline regression on the RC branch: `powershell -File tools\offline_guard\run_milestone_suites.ps1 -Python <venv python>` -> allowlist, reviewed set, guard self-test, Node DOM-double tests; Ollama count equal before/after. Static compile on 3.12 and 3.13 with warnings as errors.
4. Optional dry run (no package): `set KALI_PKG_DRY=1`, `set KALI_PKG_OUT=%TEMP%\rc-dry` (never the phase2a folder), then `python tools\offline_guard\run_offline_strict.py build_release_ab` with `PYTHONPATH=deployment\kali_release_ab`. Review `DRY_RESULT.json`.
5. Real build into a NEW folder: `set KALI_PKG_OUT=C:\Users\Jayson\Desktop\phase2a` and run the same command without `KALI_PKG_DRY`. The folder name carries a new timestamp (`kali-release-abc-<ts>`); the builder uses `mkdir(exist_ok=False)` so it cannot overwrite an existing folder. The builder re-asserts the old zip hash before and after.
6. Immediately re-hash the three existing zips and compare with section 1.

## 5. Manifests and integrity checks (what must exist and be checked)

| Artefact | Check |
|---|---|
| `PACKAGE_REPORT.json` | commit, branch, built-at, `milestones: A+B+3`, source zip SHA-256, base archive SHA-256, dependency archive SHA-256 (must equal the pinned values), `native_demonstrations_enabled: false`, `copied_to_kali: false` |
| `OVERLAY_REPORT.json` | every overlaid file with status same/differs/new and SHA-256; `mycyberai_closure` must now list `phase3/*` modules; `mycyberai_not_shipped_count` recorded |
| `SHA256SUMS.txt` | every file in the folder except itself; verified by `verify_release.py` and by the transfer verifier |
| `<name>.zip` + `.zip.sha256` + `<name>.verify_transfer_on_kali.sh` | zip hash equals the sidecar; the verifier embeds the zip and manifest hashes; `bash -n` clean |
| `SECRET_SCAN.json` | no findings (patterns for secrets, machine paths, weights, logs, databases; `.sqlite3` is in `BAD_NAMES`, so no Phase 3 database may ship) |
| `READINESS.md`, `verification/*.txt` | required tests from the extracted tree: green with 0 blocked network attempts; installer import self-check names `mycyberai.phase3` modules too (extend `PYCHECK`) |
| Research samples | `research_samples/manifest.json` hashes match the files (Phase 3 re-checks at ingest) |
| Pins | `WHEEL_SHA`, base archive and dependency archive hashes unchanged; wheel list unchanged unless a Phase 3 dependency is added (none expected: stdlib + fastapi/pydantic) |
| No leakage | `git archive` content only; no `.agy-session`, `.agy-review`, `artifacts/`, `data/`, `.env`, logs |

## 6. Rollback

- Build side: delete nothing. The RC is a new folder + zip; the A+B package stays installed and valid. Abandoning the RC = ignore the folder.
- Kali side (after approval): the existing `rollback.sh` (read-only checks by default; `--quarantine-launcher` MOVES only the optional menu entry under `MYCYBERAI_APPROVED_ROLLBACK=yes`). The RC installs side by side under its own folder and data directory, so v1 and A+B are never written. Phase 3 data lives in one SQLite file inside the RC data directory; removing that directory removes all Phase 3 state.
- Data: nothing is migrated destructively (see I-10). Never point the RC at v1's or A+B's data directory; start it with a fresh `XDG_DATA_HOME`.
- Stop conditions at any step: a hash mismatch, a test failure, an unexpected network attempt (`blocked_network_attempts` > 0), a change in the Ollama count, or any file changed under the existing phase2a packages -> stop, report, do not continue.

## 7. Exact validation steps

**Windows PC (offline, after build)**
1. The shipped `verify_release.py` (source: `kali_desktop/installation_readiness/verify_release.py`) against the new source zip (the builder already does this; repeat from the final folder).
2. Compare `SHA256SUMS.txt` against the folder with the transfer verifier logic (`sha256sum -c`).
3. Re-run the REQUIRED tests from an EXTRACTED copy of the final zip into `%TEMP%` (not from the repo), strict guard, and the Node `learning_studio_ui.cjs`.
4. `node tests\phase3_dashboard_ui.cjs` (DOM double) and the Studio panel's equivalent. No browser.
5. Re-hash the three existing zips; confirm the Ollama count.

**Kali (each stage a separate approval; none started)**
- **G3 [APPROVAL: transfer]** copy the zip, its `.sha256` and the verifier to Kali; run the verifier (read-only): zip SHA-256 and `SHA256SUMS` must match the Windows values.
- **G4 [APPROVAL: install]** run `backup_v1.sh` + `verify_backup.sh` (read-only on v1), then `install_side_by_side.sh` with the documented approval variables; it creates only new paths and runs the import self-check (this is the first CPython 3.14 evidence). Stop on any failure.
- **G5 [APPROVAL: first launch]** start only from the RC folder with a fresh `XDG_DATA_HOME`; follow `SMOKE_CHECKLIST.md` extended with: Phase 3 panel loads; labels SIMULATED/OBSERVED/HEURISTIC visible; claim check shows Facts/Uncertain/Unsupported and never "verified"; experiments show SIMULATED labels and refuse real targets; no outbound connection (observe with the OS tools, not the app).
- **G6 [APPROVAL: any real model]** Ollama/Qwen use on Kali is a separate decision and is not part of this RC.

## 8. Approval gates summary

| Gate | What | Who decides |
|---|---|---|
| G0 | Merge `nightshift/max-audit` (and the Antigravity branch) | Jayson |
| G1 | Implement and review the Studio Phase 3 hosting (I-2/I-3) | Jayson |
| G2 | Build the RC (new folder, offline) | Jayson |
| G3 | Transfer to Kali | Jayson |
| G4 | Install side by side on Kali | Jayson |
| G5 | First launch on Kali | Jayson |
| G6 | Any real model or browser/service test | Jayson |
