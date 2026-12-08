# Windows startup and offline testing

Status: written 2026-11-11. Every step is marked **Verified** (actually run and checked during
this review), **Untested** (not run, so treat it as unconfirmed).

## Scope and safety status

- MyCyberAI lessons are **simulation-only**. Every lesson, demonstration and exercise is
  labeled SIMULATED. Nothing in a lesson runs a command or contacts a computer.
- **Q1 is BLOCKED.** Nothing in this guide enables it.
- **Kali SSH is disabled by default.** `Start-MyCyberAI.ps1` now sets
  `MYCYBERAI_KALI_SSH_ENABLED=0`, `MYCYBERAI_LAB_ENABLED=0` and
  `MYCYBERAI_LIVE_TEACHER_ENABLED=0`, and no longer needs any SSH key file for ordinary study.
  SSH can only be turned on with the explicit `-EnableKaliSsh` switch. That path is untested,
  is not part of study, and needs a separate authorization. Do not use it.
- No live Kali, VMware or lab operation is described or tested here.

## Paths

These are the paths used on this PC (Jayson's) and checked on 2026-11-11. Use your own
checkout path elsewhere.

| What | Path | Status |
|---|---|---|
| Git checkout (clean copy of the project) | `C:\Users\Jayson\Desktop\MyCyberAI-origin-clean` | Verified |
| Git worktree for the local Qwen teacher | `C:\Users\Jayson\Desktop\MyCyberAI-agy-phase2a` | Verified |
| Git worktree for the launcher and docs | `C:\Users\Jayson\Desktop\MyCyberAI-launcher-docs` | Verified |
| Git worktree for the integrated Phase 2 branch | `C:\Users\Jayson\Desktop\MyCyberAI-phase2-integration` | Verified |
| Old original project `...\cybersecurity_AI` | not used by this guide | Not used |

Older README text pointed at `...\cybersecurity_AI`. Use a git checkout or worktree instead.
A checkout has **no `.venv`**; create one as shown below.

## Python environment

Verified on this PC with Python 3.12.10, from the default PyPI index, inside a project-local
virtual environment (`.venv` is git-ignored):

```powershell
Set-Location '<path to your MyCyberAI checkout or worktree>'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install "fastapi>=0.115,<1" "httpx>=0.27,<1" "uvicorn>=0.30,<1"
```

Verified result on 2026-11-11: fastapi 0.162.4, starlette 1.10.0, pydantic 2.14.3,
httpx 0.28.1, uvicorn 0.54.0, click 8.5.1. That is enough for the offline tests in this guide.
`requirements.txt` also lists Pillow (image decoding). It was **not** installed, so the image
feature and any test needing it are **Untested**. `cryptography` is not in `requirements.txt`
and was not installed; the tutor crypto tests that need it are excluded by
`CLOUD_TEST_POLICY.md`.

## Starting the app (safe default)

```powershell
Set-Location '<path to your MyCyberAI checkout or worktree>'
.\Start-MyCyberAI.ps1            # Untested: the launcher was reviewed and parse-checked, never run
.\Start-MyCyberAI.ps1 -Port 8001 # Untested
```

What the launcher does (verified by reading the script and by `tests/test_launcher_defaults.py`):
sets the three switches above to `0`, sets the database path (default `data\chats.sqlite3`
inside the checkout), checks that `.venv\Scripts\python.exe` exists, then runs
`scripts\run_local.py`, which binds `127.0.0.1` only. Open http://127.0.0.1:8000 (or your port).
`PowerShell` syntax of the script was parse-checked (0 errors). Starting the server was not tried.

Stop with Ctrl+C. Do not bind to `0.0.0.0` or put a public proxy in front of it.

## Ollama (local model) requirements

- Ordinary Teacher and Research chat uses a local Ollama server, default
  `http://127.0.0.1:11434`, and the model `qwen2.5:7b` (override with `MYCYBERAI_MODEL`).
- The Kali lessons do **not** need Ollama. They use the built-in stub teacher by default.
- The app never downloads a model or installs Ollama. Start Ollama yourself
  (`ollama serve`, or the tray app) and confirm the model is present (`ollama list`).
  Both commands are **Untested** here; Ollama was not started or called during this review.

## Teacher and fallback behavior

- By default every lesson answer comes from the stub teacher (`teacher: "stub"`).
- The optional local Qwen teacher (`mycyberai/local_qwen_workflow_teacher.py`, class
  `LocalQwenWorkflowTeacher`) is **present** and is an explicit opt-in. It is **not wired at
  startup**: `create_app(...)` defaults to `workflow_teacher=None` (`mycyberai/api.py`), there is no
  environment switch for it, and `Start-MyCyberAI.ps1` does not enable it. A caller injects it with
  `create_app(settings, workflow_teacher=LocalQwenWorkflowTeacher(settings))`. It talks only to the
  local Ollama address in `OLLAMA_URL` (`config.py` rejects any non-loopback address), asks for a
  JSON `text` answer, and has a 30 second deadline (up to 180) that also cancels the in-flight request.
  Live use is **Untested**: it has only been exercised with mocked clients and a real event loop.
- If the Qwen teacher fails (Ollama off, model missing, timeout, empty, malformed, oversized or
  unsafe text, or an unsupported claim of execution), the lesson answer falls back to the stub.
  The answer keeps `teacher: "stub"`, adds `teacher_status` (`fallback_error`,
  `fallback_timeout`, `fallback_invalid`, `fallback_undifferentiated` or `fallback_shallow`), and never includes error text, URLs or credentials.
  Fallback text is the normal stub lesson text; it is never presented as Qwen-written. The lesson
  page labels it "Stub teacher" and adds a line saying the optional model teacher did not answer.
- Each level gets its own instructions. The prompt for beginner asks for plain words and an analogy,
  intermediate asks for the flags and a line-by-line reading of the simulated output, and advanced
  asks for internals, encodings, limits and a defender's view of how evidence can be hidden. Only
  that level's lesson text is sent. A live run on 2026-11-11 showed the three levels coming back
  almost word for word alike before this change; the changed prompts have **not** been re-run live.
- Intermediate and advanced answers must have labeled parts (intermediate: "Parts of the example",
  "Reading the output", "Common mistake"; advanced: "Internals", "Options beyond the example",
  "Limits", "Defender view"). The prompt names the example's own parts, simulated output lines and
  mistakes, and for advanced a per-tool list of option facts (for `strings`: -n, -e, -t, -a). A cheap
  offline check then requires every flag and part of the example, a reference to an output line, a
  mistake from the lesson, two option words, and words from the lesson's own limits and defensive
  text. An answer that fails is replaced by the level's built-in text with
  `teacher_status: "fallback_shallow"`. The check is structural: it cannot judge whether an answer is
  correct or clear, and a good answer that words things differently can be rejected (safe, but the
  learner then sees the built-in text). A sentence saying the tool identifies vulnerabilities or
  entry points is refused as `fallback_invalid`. The existing text screen is cautious: a phrase such
  as "in a real scan" is refused too, so some `nmap` answers will fall back.
- Structured output: for intermediate and advanced the model is asked, through Ollama's `format`
  JSON schema on `/api/chat` (the endpoint, defaults and the loopback-only URL are unchanged), for one
  string field per part: intermediate `example_parts`, `reading_output`, `common_mistake`; advanced
  `internals`, `options`, `limits`, `defender_view`. The app renders the fields into the labeled text
  above and runs the same safety screens and structure check on that text. Not JSON, not an object, a
  missing, extra, empty, non-text or too long field, or a field that contains another part's label is
  `fallback_invalid`; a model flag smuggled in as an extra field is refused the same way. Beginner still
  uses a single `text` field. Thresholds are listed at the top of `mycyberai/level_structure.py`; words
  are matched by a light stem and option words accept synonyms, so a paraphrase is not rejected only for
  wording. This format has **not** been tried against the live model.
- If a model answer is nearly identical (three-word-phrase overlap of 0.5 or more) to a model answer
  already given at a different level in the same session, it is replaced by that level's own stub
  text with `teacher_status: "fallback_undifferentiated"` and is not stored in the history as a model
  answer. The lesson page says the model answered almost the same as another level. Asking the
  same level twice is never flagged. The measure is a heuristic, not a quality check.
- `x.x`, `simplify` and `explain again` always restart the full lesson (all fourteen study
  points) from the stub, whether or not Qwen is available.
- Model text is never turned into a command. Nothing it says authorizes a run.

## Troubleshooting: Qwen unavailable

1. Lessons keep working. A `teacher_status` starting with `fallback` means the stub answered.
2. Is Ollama running locally? Start it (`ollama serve`, Untested) and check `ollama list` (Untested).
3. Is the model present? The default is `qwen2.5:7b`; the app never pulls models.
4. Is something else using `127.0.0.1:11434`? Only use a local address.
5. Slow machine? The adapter has a 30 second deadline (maximum 180) and then falls back.
6. Do not enable Kali SSH, the lab or the live teacher to "fix" this. They are unrelated.

## Offline tests

All commands below are **Verified** on this PC (2026-11-11) from a worktree with the venv above.
They use fixtures and mocks and need no Kali, SSH, Ollama or internet. Keep the research,
Kali SSH, lab and live-teacher switches off (clear any `MYCYBERAI_*` variables first).

```powershell
Set-Location '<path to your MyCyberAI checkout or worktree>'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONPATH = '.;tests'
.\.venv\Scripts\python.exe -B -m unittest -v test_launcher_defaults
node tests\kali_curriculum_ui.cjs
```

The wider lesson tests (`test_learning_workflow`, the Qwen adapter tests and the allowlist) were
verified on `feature/phase2-integration` with a no-network guard (see `PHASE2_ACCEPTANCE_REPORT.md`
for counts). That branch also fixes a Windows-only test cleanup error (an unclosed SQLite file stops
the temporary folder from being deleted).

## Demo script (mock verified, live not run)

```powershell
.\.venv\Scripts\python.exe -B scripts\demo_qwen_workflow.py --tool strings          # mock: Verified, no network
.\.venv\Scripts\python.exe -B scripts\demo_qwen_workflow.py --tool strings --live   # Untested: needs separate approval
.\.venv\Scripts\python.exe -B scripts\demo_qwen_workflow.py --tool all                   # mock, all seven tools: no network
.\.venv\Scripts\python.exe -B scripts\demo_qwen_workflow.py --tool all --live              # 21 local requests, one at a time: needs separate approval
```

Mock mode uses an in-process fake model. `--live` sends requests only to the local Ollama address
(default `127.0.0.1:11434`) and, for its fallback check, to `127.0.0.1:9`, where nothing listens. It
refuses to start if the Kali SSH, lab or live-teacher switches are on, starts no server, and shows
model text as text only. It prints each answer in full with its elapsed milliseconds, and
`--json-out C:\path\outside\repo\run.json` also writes the texts, teacher, status and timings (never
prompts or environment values) to a new file. It refuses a path inside the repository, a path that
is not `.json`, and an existing file. When a level falls back, the console prints a short `missing: ...`
line (every unmet structure marker, or the safety screen that refused it) and the rejected model text,
and the result file adds a `rejected` object with the same text, the markers and the safety hits.
Only this script keeps that text, in memory; the app, its database and its history never store it.
A failed model call records only the exception type. Two approved live runs on 2026-11-11 (`strings` only) showed
that the local model answers all three levels. In the second run the beginner answer was good but
the intermediate and advanced answers were weaker, and their full text was not captured. The prompts
and checks above were added in response, and have **not** been re-run live. Validation is **partial**.

The cloud-safe allowlist and its rules are in `CLOUD_TEST_POLICY.md`. Do not run blanket
discovery (`unittest discover`): it includes local-only, native Windows and live-service tests.
Tests that touch Kali, SSH, VMware, real Ollama or external hosts are not part of this guide.

## Security restrictions (non-negotiable)

- Q1 stays BLOCKED; no live execution, scans or autonomous experiments.
- No Kali VM boot or access, no SSH, no VMware or Windows firewall/network changes.
- No live teacher; no unrestricted shell; model text never becomes a command.
- Keep secrets (keys, passwords, tokens) out of source, prompts, logs and chat. The launcher
  checks that SSH key files exist only in the opt-in path and never reads their contents.
- Install nothing system-wide; use the project `.venv`; do not push, merge or deploy without
  separate approval.
