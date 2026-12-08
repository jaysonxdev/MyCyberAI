# Kali install preparation review (t78u)

Offline review of package `kali-release-ab-20261111-213507` (commit `4147a9c`) on the Windows PC before anything is installed on Kali. Nothing was run on Kali, nothing installed or started, no network, no live model.
Method: read every script and guide; extracted the source and dependency zips to a scratch folder; AST-scanned every shipped `.py` for imports (stdlib / shipped / wheel / missing); ran the installer's own self-check command against the extracted tree.

| ID | Severity | Finding | Status |
|---|---|---|---|
| K-1 | High | `install_side_by_side.sh` step 6 ran `python -I -B -c "import kali_desktop.api ..."` from the install folder. `-I` (isolated mode) removes the current directory from `sys.path`, so `kali_desktop` cannot be imported (reproduced: `ModuleNotFoundError`). It also imported `mycyberai.glossary`, which is **not shipped** (Studio does not use it). Steps 1-5 would have completed (folders, venv, launcher), then the script would exit 1 at step 6: an install that works but reports failure. | Fixed in `8cdbecc` (no `-I`, explicit `sys.path`, only shipped modules); builder now runs the same command on the extracted tree. |
| K-2 | Medium | An existing `MyCyberAI-Studio.desktop` (earlier Studio test install) made the installer refuse. Worse, the launcher it creates starts Studio with the default data directory `~/.local/share/mycyberai-browser`, which is **v1's own** data directory; `DesktopStore.initialize()` would add tables to v1's database. | Fixed: menu entry is OFF by default; `install_studio.sh` runs with a private `XDG_DATA_HOME` inside the new folder; `MYCYBERAI_INSTALL_LAUNCHER=yes` creates `MyCyberAI-Studio-AB.desktop` with its own data directory `~/MyCyberAI-release-ab-data`. An existing launcher is never touched. |
| K-3 | Medium | No preflight for the interpreter. The pinned `pydantic_core` wheel is `cp314 manylinux x86_64`; on any other Python pip fails only after folders and venv were created. | Fixed: read-only preflight (x86_64, CPython 3.14, venv/ensurepip) before anything is created. |
| K-4 | Medium | `SMOKE_CHECKLIST.md` step 1 started `python -B -m kali_browser` without `cd`; the package is only found from `~/MyCyberAI-release-ab`. | Fixed (checklist has the `cd`). |
| K-5 | Low | `rollback.sh --quarantine-launcher` moved `MyCyberAI-Studio.desktop`, which could be an older launcher that is not part of this release. | Fixed: moves only `MyCyberAI-Studio-AB.desktop`. |
| K-6 | Low | INSTALL.md listed the transfer and backup steps as if new; the app auto-stops after 60 s without a page load and after 1 h (undocumented). | Fixed in INSTALL.md / checklist. |
| K-7 | Low | `pgrep -f 'python.* -m kali_browser'` in `backup_v1.sh`/`rollback.sh` also matches a running v1 (intended for the backup, wording clarified for rollback). | Wording fixed; behaviour kept. |
| K-8 | Info | `kali_desktop/packaging/../install_studio.sh` prints a usage line naming `install_offline.sh`; `kali_desktop/__main__.py` imports PySide6 (not installed, not the entry point). | Open, harmless (shipped source left as is). |
| K-9 | Info | Import scan: every third-party import of the shipped code (`fastapi, uvicorn, httpx, starlette, pydantic, ...`) is covered by the 17 wheels; the only other third-party import is PySide6 in the unused Qt entry point. No shipped module imports an unshipped local module. | OK |
| K-10 | Info | `verify_backup.sh` checks regular files only; symlinks inside the backup (for example the venv's `bin/python`) are not hashed. Same as the old manifest. | Accepted |

## Python / wheels
All 16 pure wheels are `py3-none-any`. The one binary wheel is `pydantic_core-2.50.2-cp314-cp314-manylinux2014_x86_64`, which pip accepts only on CPython 3.14 x86_64 with glibc >= 2.17. The earlier Kali inventory in this repo reports CPython 3.14.7, x86_64, glibc 2.43 (user-reported, not independently verified), and v1 itself is built from the same dependency archive.

## Ports and data
`kali_browser` binds `127.0.0.1` port 0 (random free port), so v1 and the release cannot collide on a port. They do collide on data: both default to `$XDG_DATA_HOME/mycyberai-browser`. Studio must always be started with a fresh or dedicated `XDG_DATA_HOME`.