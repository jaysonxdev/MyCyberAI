# MyCyberAI v0.4 Phase 1

A local cybersecurity learning and research workspace using FastAPI, SQLite, and the existing Ollama `qwen2.5:7b` model. v0.4 adds a separate, disabled-by-default approval-bound laboratory runner. No unrestricted shell, root access, automatic model downloads or public hosting.

## Launch on Windows PowerShell

Study sessions are **simulation-only**. Q1 stays BLOCKED, and Kali SSH, the laboratory and the live teacher stay **off**. The full guide, with each step marked verified or untested, is [docs/WINDOWS_STARTUP.md](docs/WINDOWS_STARTUP.md).

A git checkout or worktree has no `.venv`. Create one inside it (verified with Python 3.12 on 2026-11-11):

```powershell
Set-Location '<path to your MyCyberAI checkout or worktree>'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install "fastapi>=0.115,<1" "httpx>=0.27,<1" "uvicorn>=0.30,<1"
```

Ordinary chat needs a local Ollama server (default `http://127.0.0.1:11434`, model `qwen2.5:7b`). The Kali lessons do not. If Ollama is not already running in the tray, start it yourself in a separate terminal (`ollama serve`, untested here). The app never pulls models.

Start the app (untested: the launcher was reviewed and parse-checked but not run):

```powershell
Set-Location '<path to your MyCyberAI checkout or worktree>'
.\Start-MyCyberAI.ps1
```

`Start-MyCyberAI.ps1` sets the SSH, laboratory and live-teacher switches to `0`, needs no SSH key file, and binds `127.0.0.1` only. The `-EnableKaliSsh` switch exists only as an explicit opt-in that needs separate authorization; do not use it for study. Open http://127.0.0.1:8000. Stop with Ctrl+C. Do not bind to `0.0.0.0` or use a public proxy. The application is a single-user local service, with one model generation at a time and one worker.

The optional local Qwen lesson teacher exists but is an explicit opt-in that startup does not enable; if it cannot answer, the lesson falls back to the built-in text and says so. It has only been tested with mocked models. See the guide.

Offline tests (verified): `$env:PYTHONPATH = '.;tests'` then `.\.venv\Scripts\python.exe -B -m unittest -v test_launcher_defaults`. See `CLOUD_TEST_POLICY.md` for the allowlist; do not run blanket discovery.
## Features and use

- Responsive dark interface with collapsible mobile sidebar, session history, model availability, and new-chat mode selection.
- Teacher Mode: step-by-step explanations, guided learning, and one-question-at-a-time quizzes.
- Research Mode: technical offensive and defensive security, malware and firmware analysis, reverse engineering, networks, and forensics. Legitimate offensive education is supported. Model behavior is prompt-guided and may vary.
- Incremental streaming, Stop, safe error messages, and saved partial responses on normal disconnects. Enter sends; Shift+Enter adds a line.
- Conversations receive a title from the first message. Rename changes it. Mode is fixed per conversation; start a new conversation to switch modes.
- Safe Markdown subset: headings, paragraphs, ordered/unordered lists, blockquotes, bold, inline code, fenced code with copy, and HTTP(S) links. Raw HTML is displayed as text. No CDN assets or external fonts. Tables, nested Markdown, and syntax highlighting are not implemented.
- Seven read-only Linux tool references with official documentation links and example text. Opening documentation requires internet; inference and chat do not.

## Configuration

Set environment variables in PowerShell before starting the server, e.g. `$env:MYCYBERAI_TIMEOUT = '240'`. `.env.example` documents defaults; `.env` files are **not** automatically loaded.

| Variable | Default | Purpose |
| --- | --- | --- |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Loopback-only HTTP Ollama endpoint |
| `MYCYBERAI_MODEL` | `qwen2.5:7b` | Existing installed model name |
| `MYCYBERAI_DATABASE` | `<project>/data/chats.sqlite3` | SQLite file; parent directory created on startup |
| `MYCYBERAI_TIMEOUT` | `180` | Upstream connect/read timeout in seconds |
| `MYCYBERAI_CONTEXT_MESSAGES` | `20` | Maximum recent messages supplied to the model |
| `MYCYBERAI_LOG_LEVEL` | `INFO` | Application log level |

`OLLAMA_HOST` configures Ollama itself, not FastAPI. Set it before starting Ollama. The app cannot change the binding of an already-running Ollama process. Ollama requests use an 8192-token context and a 2048-token output cap. History is also capped by characters to limit resource use; this is an approximation, not exact token counting. Earlier history stays in SQLite but may be excluded from the prompt. Actual memory use and GPU offload depend on Ollama and concurrent workloads.

## Persistence and logs

SQLite creates `data/chats.sqlite3` automatically. It uses WAL mode and parameterized SQL. Conversations, mode, titles, message timestamps, and complete/error/interrupted response status persist across application restarts. No delete endpoint is provided. Stop the app before backing up the data directory; do not delete it when upgrading. History is local plaintext, not encrypted. The legacy v0.1 app was stateless and has no history to migrate.

Application logs are JSON on stderr with request IDs, response-header latency, and error categories; prompts, generated content, and raw upstream errors are excluded. Uvicorn emits its own access logs separately. Model availability means Ollama lists the configured model, not that GPU inference has been benchmarked.

## Architecture and API

- `app.py`: preserves the `app:app` entry point.
- `mycyberai/api.py`: app factory, local request boundary, REST endpoints, NDJSON stream, busy guard, safe errors, structured logging.
- `config.py`, `storage.py`, `ollama.py`, `modes.py`, `catalog.py`: environment configuration, SQLite repository, model adapter, learning prompts, reference data.
- `execution.py`: typed protocol and disabled adapter for a future **separate** VM execution service. No shell, subprocess, VM connection, credentials, or execution route exists in the runtime.
- `static/`: standalone HTML, CSS, and JavaScript client. The API is independent of this client for future Flutter integration.

| Endpoint | Behavior |
| --- | --- |
| `GET /api/status` | Version, model readiness, generation busy state, disabled execution flag |
| `GET /api/conversations` | List saved conversations |
| `POST /api/conversations` | Create with `{ "mode": "teacher" }` or `research` |
| `GET /api/conversations/{id}` | Conversation with ordered messages |
| `PATCH /api/conversations/{id}` | Rename with `{ "title": "My lab" }` |
| `POST /api/conversations/{id}/messages` | Send `{ "message": "..." }`; receive NDJSON events |
| `GET /api/tools` | Read-only reference catalog |
| `POST /chat` | Backward-compatible, stateless v0.1 request and `{ "answer": "..." }` response |

Each stream line is a JSON object with `type`: `start` (conversation ID), `token` (`content`), `error` (`message`), or `done`. An HTTP 200 stream can contain an error event: clients must inspect event types and require `done` for successful completion. Blank or oversized inputs return 422; missing sessions 404; concurrent generation 409. Failed/interrupted assistant responses are displayed and saved but excluded from later model context.

There is no authentication or LAN/mobile access in v0.2. Host/origin checks and a restrictive content security policy protect the local web interface. Future Android access needs an authenticated transport design; do not expose this service to add mobile access. A future offline mobile model should implement a separate model adapter and must be selected/downloaded explicitly.

## Future VM execution boundary

Keep execution outside the web app in an isolated Kali/Parrot VM with an unprivileged account. Before enabling an adapter, require authenticated transport, typed allowlisted operations (never raw shell strings), explicit approval, authorized lab/target scope, output and time limits, audit records, and network/filesystem isolation. The present `LabExecutor` protocol is only a design seam; none of those future controls are implemented or claimed as active execution protection.

## Tests

No additional test packages are required:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --check static/app.js
```

The optional real-model integration check starts a temporary loopback server, streams a short answer from the existing Ollama model, verifies SQLite persistence across app restart, and checks disconnect recovery. It uses a temporary database and never changes your chat history:

```powershell
$env:MYCYBERAI_REAL_TEST = '1'
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
Remove-Item Env:MYCYBERAI_REAL_TEST
```

If Ollama is offline, start it and retry. If the status says model missing, verify `ollama list` and the configured name; the app will not download a replacement. Generation can take longer on a cold model. AI responses can be inaccurate; verify commands and technical conclusions against primary documentation and use authorized isolated labs.

### Optional browser verification

`tests/browser_smoke.cjs` uses the existing Chrome installation and Node 22 through Chrome's loopback debugging interface; it installs nothing. Run it only against a dedicated test database because it creates a real chat. Start a verification server in one terminal:

```powershell
$env:MYCYBERAI_DATABASE = 'data/ui-verification.sqlite3'
.\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8765 --workers 1
```

Then in another terminal in the same project:

```powershell
node tests/browser_smoke.cjs
```

The script closes its headless browser and saves desktop/mobile screenshots in `artifacts/`. It tests real chat, reload/history, mode restore, safe Markdown/code, catalog filtering, responsive layout, sidebar behavior, and browser errors. It assumes Chrome's standard Windows installation path and free debugging port 9223. Mobile checks use browser emulation, not a physical Android device. Stop the verification server before normal use. Environment variables are scoped to each PowerShell terminal; for normal launch in that same terminal, run `Remove-Item Env:MYCYBERAI_DATABASE` to return to the main history database.

Normal disconnects preserve partial output; a forced process termination or power loss during generation can lose the in-progress assistant text. Completed messages and the submitted user message are committed independently. There is no RAG, live web search, file upload, encrypted storage, executable tool integration, or Android client in this version.

## Adaptive Teacher Mode

Teacher Mode defaults to **Beginner**. Select Beginner, Intermediate, or Advanced in the existing chat toolbar. You can change it during a conversation while the model is idle. Each conversation stores its own level; reopening it restores that level. Existing v0.2 databases receive an additive `teaching_level` column defaulting to Beginner. Existing titles, messages, and Research Mode are retained. Research prompts ignore teaching levels.

The tutor is instructed to explain one concept at a time, use simple English and everyday analogies, define unfamiliar terms, ask one concrete comprehension question, and wait. It uses recent conversation context to adapt to the learner's answer and correct one misunderstanding at a time. Teaching style and comprehension checks are model-guided, not a deterministic assessment engine; Qwen can still be verbose or make mistakes. No learner scores or inferred ability profiles are stored.

Type any of these commands in Teacher Mode (case-insensitive, with surrounding whitespace ignored):

| Command | Meaning |
| --- | --- |
| `x.x` or `simplify` | Stay on this concept; use easier words and a different analogy |
| `explain again` | Try a different explanation without advancing |
| `show example` | Give one concrete example of the current concept |
| `practice` | Give one small text-only exercise and wait for your answer |

Shortcut buttons send the same commands. If no topic exists yet, the tutor is instructed to start with password safety. Commands are saved as the learner typed them (after whitespace trimming). The stateless `/chat` endpoint also uses Beginner guidance and recognizes these commands, but has no previous conversation context.

In **Linux tools catalog**, choose **Learn step by step** for any tool. The guided interface presents What it does, Why we use it, Command explained, Example output, and Practice exercise, one section at a time. Write a short answer or describe your confusion before continuing; Previous returns to earlier steps. All examples and outputs are invented and labeled as simulations. Nothing executes. Notes live in page memory only, so reloading or opening a new lesson resets them. **Discuss with tutor** prepares a chat draft with the current step and your answer; press Send to save and discuss it. From Research Mode, this prepares a new Teacher conversation without changing your Research chat. Lesson notes are not automatically graded.

API additions:

- `POST /api/conversations` accepts optional `teaching_level`: `beginner` (default), `intermediate`, or `advanced`.
- `PATCH /api/conversations/{id}/level` accepts `{ "teaching_level": "intermediate" }`; returns the conversation. Invalid levels return 422, missing chats 404, and changes during generation 409.
- Conversation list/detail responses include `teaching_level`.
- `GET /api/tools/{tool_id}/lesson` returns the five curated sections, question per section, and simulation/disabled-execution flags. It never calls Ollama or tools.

The tutor test suite covers the old database migration, restart persistence, all three levels, command handling, session isolation, unchanged Research prompts, and every simulated lesson. The browser check additionally exercises live Beginner replies, the `x.x` shortcut, changing and restoring levels, and guided lesson navigation.

## v0.3 Phase 1: bounded autonomous intelligence

Open **Research dashboard** in the sidebar. The existing Teacher/Research chats, per-chat teaching levels, simplification commands, streaming, history, and read-only tool lessons remain available. New `intel_*` SQLite tables are added to the same database without deleting or replacing chat tables.

### Offline and scheduled online operation

Offline is the default. Cached evidence reviews, persisted jobs, daily digests, and beginner lesson recommendations work without internet. To enable scheduled **official JSON/metadata reads**, set this before starting the same localhost server:

```powershell
Set-Location 'C:\Users\Example\Desktop\cybersecurity_AI'
$env:MYCYBERAI_RESEARCH_ONLINE = '1'
.\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8000 --workers 1
```

Use exactly one application process/worker for this single-user scheduler and restart recovery design. Two concurrent application instances must not share a database. The application must be running for scheduling; no Windows service or Task Scheduler changes are installed. No network listener is added. Outbound HTTPS reads do not scan targets or connect to user devices. `MYCYBERAI_RESEARCH_ONLINE=0` disables external research reads; Ollama remains local.

When enabled, due feeds are queued at startup and checked every minute. Successful feeds refresh after six hours; failed feed reads back off for 15 minutes. HTTP 429/503 additionally honors a bounded Retry-After delay. Update metadata is checked daily. A separate cached-evidence review runs at most once per 24 hours when claims are present (a recent manual review also satisfies that schedule). These are independent bounded sessions, never an unbounded chain of model-generated tasks. There is no AI model call in the scheduler or evidence worker, so background intelligence does not consume the chat model's GPU context.

### Jobs and cancellation

Use **Queue review** to review up to ten cached CVE identifiers matching an optional literal topic or ID. A Phase 1 experiment checks cached attributed records for one CVE. It does not execute code or reproduce a vulnerability. Feed-sync experiments are one bounded source batch each; update-check jobs perform one bounded metadata step.

- Each job has a configurable maximum of **7,200 seconds** and **10 experiments**; API requests cannot raise either limit.
- The session clock starts when the worker first claims a job. Queued waiting time is not session time.
- Persisted jobs store status, original deadline, experiment count, target snapshot, results, and recovery count. Statuses are queued, running, completed, failed, cancelled, and timed_out.
- Cancellation interrupts the current asynchronous operation. **Stop all research** persists the kill switch, cancels running and queued research jobs, and prevents new research work. Chat and read-only dashboard access remain available. Resume does not resurrect cancelled jobs.
- On shutdown, in-flight work returns to queued with its deadline intact. After a crash, running jobs are recovered; expired sessions become timed_out. Completed experiment checkpoints are unique per job/target, so a resumed review does not repeat committed experiments. An interrupted uncommitted read can be repeated safely through deduplication.
- The pending queue is limited to 100 jobs. Dashboard lists are bounded to recent jobs/findings/memory for responsiveness; older records remain in SQLite.

The limits are application-enforced and tested using short/accelerated deadlines, not a two-hour wall-clock endurance run. SQLite and short local normalization transactions are synchronous; cancelling a job takes effect at the next asynchronous boundary. A forced process shutdown may lose an unfinished step, not a committed checkpoint.

### Sources, citations, and ingestion limits

| Source | Official data and scope |
| --- | --- |
| NVD | [CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities), recent modified-date windows, 200 records per page and two pages per batch. Incomplete windows keep a pagination cursor. First run starts with the previous 24 hours; after a very long outage the lookback is bounded to 119 days and the gap is reported. |
| CISA KEV | [Official catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), complete current JSON catalog up to a 10,000-record safety limit. |
| CVE Program | [Official CVE List V5](https://github.com/CVEProject/cvelistV5), latest `cves/delta.json` plus bounded enrichment of cached CVE IDs. Up to ten records per batch and 500 pending IDs; this is **not a full historical CVE mirror** and can miss delta changes between polling windows. |

Every normalized claim has its source, validated CVE identifier, publication/modification values when supplied, retrieval timestamp, official citation, and content hash. `(source, CVE)` deduplicates current claims. Changed content produces a new append-only source-claim memory entry; unchanged re-fetches update retrieval time without duplicating memory. Absence from a later feed does not delete history; a cached listing can become stale, so check source timestamps.

The fixed HTTPS allowlist is code-owned. Feed-provided URLs and references are never fetched. CVE record paths are constructed from validated IDs. HTTP redirects are rejected, responses are limited to 12 MB, request timeouts are 30 seconds, and rate reservations persist across restart. NVD requests are spaced at least 6.2 seconds apart; CVE and other metadata reads at least 1.1 seconds per source/host. A failing source reports an error while other source steps can proceed. No API key or credentials are required or stored. This product uses the NVD API but is not endorsed or certified by NVD.

### Research memory and untrusted content

Three evidence categories remain separate:

1. **Source claims:** attributed statements from official documents, still treated as untrusted text. Old revisions remain in memory.
2. **Hypotheses:** explicitly untested suggestions about teaching value, never asserted as facts.
3. **Verified observations:** deterministic facts about locally cached record presence and source counts. These do **not** verify vulnerability validity, exploitability, attacks, or whether a real device is affected.

The worker is deliberately deterministic in this phase. There are no model-planned experiments, executable tools, free-form browsing, or vulnerability reproduction. Raw source descriptions never become system prompts or model commands. Source content is normalized with control-character/length limits and rendered with `textContent`; no HTML, JavaScript, shell text, or source-provided policy instructions are evaluated. Prompt-injection detection heuristics are not used as a security boundary. Future LLM synthesis must remain an untrusted hypothesis producer with citations, not an authority for observation verification or policy changes.

### Digest and beginner lessons

The scheduler maintains a daily digest of new/revised claims, unique CVE counts, local observation counts, citations, and fixed beginner-friendly lesson recommendations. Recommendations prepare a new Beginner Teacher chat draft; they do not automatically send a prompt or perform an action. Digests use UTC+05:30 by default (`MYCYBERAI_DIGEST_UTC_OFFSET_MINUTES=330`) to match this workspace. Reports for each day the application runs are stored; missed offline days are not reconstructed. Reopening the dashboard refreshes today's report from cached evidence. This fixed-offset setting does not implement daylight-saving timezone rules.

### Policy and kill switch

`intelligence/policy.py` defines immutable actor grants. Only application-owned operator routes can enqueue/cancel jobs or toggle the kill switch. Workers have specific read/review permissions. Model and source actors have **no** action grants. The model has no HTTP/tool callback, and text is never parsed into calls. Structured requests forbid extra actor/permission fields. Scanning, shell execution, VM access, privilege changes, executable installation, and model installation are absent from the grants and runtime.

These controls protect against source/model instructions; they are not OS sandboxing against a malicious local user or Python code modification. As with v0.2, the local API has no user authentication: any trusted local operator who can call it can use operator controls. Host/origin checks and CSP continue to protect the browser boundary. Keep the service on localhost and do not attach an untrusted proxy or client.

### Kali adapter and updates

`ReadOnlyKaliAdapter` defines discovery/version-check methods only. `MockKaliAdapter` returns explicitly **simulated** inventory and versions; it does not inspect installed programs, open a connection, or execute commands. Version compatibility tests compare those fictional fixture versions. A future real adapter still requires a separate security design.

The update checker reads only PyPI JSON metadata for existing FastAPI, Uvicorn, and HTTPX dependencies, official Ollama release metadata, and the local Ollama version endpoint. It reports installed/available versions and unavailable checks. It never follows release assets, downloads executables, runs installers, modifies packages, pulls models, or changes the filesystem beyond SQLite reports. Nonstandard/prerelease version comparisons can return unknown. Compatibility must be reviewed before any manual update. MyCyberAI application updates report **not configured**, because no upstream release repository exists in this workspace. Model updates report **not checked**, rather than pretending a registry comparison was done.

### New API and files

All endpoints below share `/api/intelligence`:

| Endpoint | Purpose |
| --- | --- |
| `GET /dashboard` | Jobs, feeds, findings, categorized memory, digest, update reports, policy, mock Kali inventory |
| `GET /jobs`, `GET /jobs/{id}` | Status and completed experiment results |
| `POST /jobs` | `{ "kind": "review", "topic": "", "max_seconds": 7200, "max_experiments": 10 }`; also `feed_sync` or `update_check` when online reads are enabled |
| `POST /jobs/{id}/cancel` | Cancel queued/running job |
| `POST /kill-switch` | `{ "enabled": true }` to stop; `false` to resume scheduling |
| `GET /memory`, `GET /digest` | Read categorized memory and today's digest |
| `GET /kali`, `GET /kali/{tool_id}/version?minimum=7.0.0` | Mocked read-only adapter interface |

`mycyberai/intelligence/` contains the policy, repository, network allowlist, feed adapters, worker/scheduler, digest, update checker, mock Kali adapter, and REST wiring. `static/intelligence.js` extends the existing interface. `tests/test_intelligence.py` exercises limits, cancellation, crash/shutdown recovery, injection isolation, deduplication, pagination, rate limiting, mock version checks, and metadata-only updates. Existing chat and tutor tests remain intact.

Standard tests require no new packages:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --check static/app.js
node --check static/intelligence.js
```

Live official-source and update checks use temporary databases and are opt-in:

```powershell
$env:MYCYBERAI_FEED_TEST = '1'
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_live_feeds.py -v
Remove-Item Env:MYCYBERAI_FEED_TEST
```

The existing `MYCYBERAI_REAL_TEST=1` check still verifies real Ollama streaming, cancellation, and persisted chat after restart. The expanded browser smoke test covers the dashboard, job queue, kill switch, mobile layout, and lesson-to-Teacher handoff. UI verification uses `data/ui-verification.sqlite3`; any `CVE-2099-9999` record there is a fictional hostile-text browser fixture, not a real source finding. No test or application component performs a security scan or contacts a real Kali VM/device.

## v0.3 Phase 2: Kali Knowledge Engine and restricted SSH

Open **Kali Tools Explorer** in the sidebar. Real SSH remains **disabled** until a dedicated account, separate identity, pinned host key, and manually installed forced-command helper are provisioned. Personal-account SSH connectivity is not used by the application. The implementation has not contacted the VM or inspected its installed software during development.

See [KALI_SETUP.md](KALI_SETUP.md) for the step-by-step manual account/key/host-key/helper setup. Nothing creates users, changes SSH configuration, alters firewall rules, or installs packages automatically. The existing Phase 1 mocked Kali interface remains explicitly simulated for compatibility; the Explorer has separate real transport diagnostics and never substitutes mock results for real inventory.

### Catalog and source distinctions

The seven original read-only lessons remain intact. The new catalog starts with those editorial seed entries, then expands through **Read official tools index** or complete restricted SSH inventory. The official index supplies source-page names, not proof of installation. The installed inventory enumerates every dpkg-registered installed package, versions, summaries, Debian package sections, executable file names and documentation locations. This is not a seven-tool allowlist: only the **metadata operations** are allowlisted. Installed packages and executable files are data, never runnable operations.

Discovery inspects package manifests and executable permission bits under `/usr`, `/opt`, `/bin`, and `/sbin`; it does not execute files or crawl arbitrary filesystem/user directories. Executable names may include helper scripts, not just interactive security tools. Man pages and selected text/gzip documentation are identified from package manifests. Software outside dpkg ownership, inaccessible paths and non-text documentation formats are outside this inventory's scope. Categories use curated seed categories or the package's documented Debian section; unclassified web-index entries remain Uncategorized rather than receiving invented categories.

The Explorer provides search by package, executable or summary, category/status filters, pagination, versions, source revisions, raw documentation, terminology and beginner/intermediate/advanced learning guidance. Installation is **unknown** until a complete inventory is committed; absent entries become **not_installed** only relative to that snapshot. Status can become stale if Kali packages change, so refresh manually. Version checks read dpkg metadata, not arbitrary `tool --version` execution.

Source text, editorial templates and AI output are labeled separately. Generic learning guidance and safe package-query examples are editorial templates, not assertions that a tool has a particular flag or feature. Tool-specific syntax and semantics must be read in cited documentation. **Ask Teacher Mode for an AI explanation** prepares a draft at the selected level; it does not send automatically. Any model-generated output, including analogies, remains fallible.

### Documentation ingestion and retrieval

- Official pages are read only from fixed `https://www.kali.org/tools/<validated-slug>/` URLs. Scripts/styles/navigation are stripped for text extraction; no page-provided command, external URL or asset is executed/followed. Redirects are rejected, reads are spaced at least 1.1 seconds apart through the persisted limiter, and each response is limited to 2 MB and 30 seconds. Index ingestion is one page; full documentation is fetched per selected entry, not an automatic crawl of hundreds of pages.
- Installed documentation is explicitly requested from a package manifest by opaque document ID. The helper resolves paths and restricts reads to regular files within `/usr/share/man` or `/usr/share/doc`. Compressed content is bounded; output is raw UTF-8 text/man source. It does not run `man`, `groff`, a pager, package programs, or document macros.
- Approved package metadata comes from the installed dpkg database, not user-supplied URLs or arbitrary apt repositories.
- Additive `knowledge_*` SQLite tables store inventory, source content, normalized hashes, source versions, retrieval times, citations and operation/result audit events. Exact source/version/content duplicates are deduplicated; changed versions are retained. Official page versions are raw response SHA256 hashes; local source versions are installed package versions. Credentials and private-key material never enter these tables, prompts, or logs.
- Teacher retrieval uses explicit package/executable-name matches. `x.x`, `simplify`, `explain again`, `show example`, and `practice` retrieve the most recent matching tool topic, including repeated simplification requests. There are no embedding packages or model downloads. At most four bounded source excerpts supplement the existing context budget; recent source versions are preferred. Raw man markup and lexical retrieval are intentionally basic and can miss useful sections in long manuals.
- Retrieved source text is serialized as **untrusted reference data in a user message**, never put into the system prompt. Static system guidance preserves teaching levels and separates documented facts, AI inference and source instructions. Source/model actors retain no policy permissions. This prevents source text from authorizing actions; it does not guarantee the model will summarize every source correctly or resist every attempt to influence answer wording.
- Streamed answers include application-added retrieved-reference footnotes saved in normal SQLite chat history. These identify what was retrieved, not a guarantee every generated sentence is supported. Research Mode retains its existing prompt and behavior.

### SSH operation boundary and recovery

The new transport uses the existing Windows OpenSSH executable with no dependency installation. It has no remote command-string parameter. The only remote command is `mycyberai-readonly-v1`; structured JSON on stdin selects `diagnostics`, `inventory`, `package`, or `document`. Names/IDs are validated locally and independently by the root-owned server helper. Unknown fields and operations, shell metacharacters, paths used as package names, or arbitrary document paths are rejected.

The host is fixed to `192.168.236.131:22` in this phase. Configured usernames must begin with `mycyberai_`; root and personal `kali` access are rejected. Explicit dedicated identity/known_hosts paths are required. Client config, agent identities, default/personal keys, passwords, interactive authentication, forwarding, user startup commands and multiplexing are disabled. A configured SHA256 fingerprint must match the dedicated known_hosts entry before process launch; OpenSSH performs strict verification during the actual connection too. Host keys are not auto-enrolled or replaced. The filename/account checks are guardrails, not cryptographic proof a human has not copied a personal key; provisioning must create a genuinely separate identity as documented.

Each SSH request has a configurable timeout up to 60 seconds (default 30), 2 MB stdout and 8 KB stderr limits. The remote helper independently has a 25-second operation deadline and an output limit. Failures report safe diagnostic codes and operation/result audit timestamps, not raw stderr, command lines, key paths, passwords or raw prompts. Diagnostics reject root, the wrong account, or the wrong helper protocol. Successful diagnostics do not independently prove every server-side restriction; administrator review is required.

Inventory runs only on operator request. It uses up to 50 packages per request (reduced when necessary to fit the output bound), a persisted offset/package-version snapshot, a maximum two-hour collection session, and staging tables. No package/tool list is silently truncated to seven entries. A package too large for the bounded protocol causes an explicit failure, not a falsely complete inventory. Only a complete, consistent snapshot changes installed/not-installed status. Restart, timeout or disconnect leaves the previous published snapshot intact; reconnect and resume manually within the original deadline. A changed package snapshot or expired deadline requires an explicit restart.

**Disconnect**, the existing global kill switch, application shutdown and SSH failures revoke connection state. The kill switch also cancels inventory. Restarting/resuming research never reconnects SSH, and the research scheduler/model never invokes it. Cached documentation remains readable while disconnected or killed. The app remains a single-user, single-process localhost API without authentication; do not expose it publicly. Server-side forced-command restrictions and administrator-managed permissions are mandatory; this implementation is not a general VM sandbox or remote process supervisor.

### Configuration and API additions

`.env.example` includes:

| Variable | Default |
| --- | --- |
| `MYCYBERAI_KALI_SSH_ENABLED` | `0` |
| `MYCYBERAI_KALI_USER` | `mycyberai_ro` |
| `MYCYBERAI_KALI_KEY_FILE` | empty; explicit dedicated file required |
| `MYCYBERAI_KALI_KNOWN_HOSTS` | empty; explicit single-host file required |
| `MYCYBERAI_KALI_HOST_FINGERPRINT` | empty; verified SHA256 pin required |
| `MYCYBERAI_KALI_SSH_TIMEOUT` | `30` seconds |

All new endpoints share `/api/knowledge`:

| Endpoint | Behavior |
| --- | --- |
| `GET /status` | Safe connection diagnostics, inventory state and audit events |
| `GET /tools?q=&category=&installed=&offset=0` | Searchable paginated catalog |
| `GET /tools/{package}` | Metadata, source revisions, document IDs and labeled learning templates |
| `POST /connect`, `POST /disconnect` | Explicit operator connection lifecycle |
| `POST /inventory` | `{ "restart": false }` to collect/resume; `true` to explicitly restart |
| `POST /tools/{package}/version` | Read installed dpkg version; never execute the tool |
| `POST /tools/{package}/documents/{document_id}` | Retrieve one manifest-owned text document |
| `POST /official-index` | Read the official tool index without VM access |
| `POST /tools/{package}/official-docs` | Read one official source page |

Implementation: `mycyberai/knowledge/`, `kali_agent/read_only_agent.py`, `static/knowledge.js`, and additive API/configuration/policy/UI integration. Existing research jobs, digests, update checker, modes and lessons remain available. There is still no scanning, exploitation, privilege escalation, arbitrary shell endpoint, model-driven SSH, automatic code/model installation, or internet exposure of the VM.

### Phase 2 verification

New tests in `tests/test_knowledge.py` cover command/argument injection, unauthorized operations, personal identities, host-key mismatch, SSH/authentication errors, output limits, timeouts, disconnect, mocked discovery, pagination beyond seven tools, atomic publication, restart/deadline recovery, document traversal, deduplication, hostile sources, RAG, teaching levels, Research Mode preservation and kill-switch boundaries. SSH and installed-man-page behavior are **mocked/unit-tested**, not live-VM verified.

Run all offline tests with the existing environment:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --check static/knowledge.js
```

Optional real official-site ingestion and local Teacher RAG verification (no VM or SSH access):

```powershell
$env:MYCYBERAI_KALI_DOC_TEST = '1'
$env:MYCYBERAI_REAL_TEST = '1'
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_live_kali_docs.py -v
Remove-Item Env:MYCYBERAI_KALI_DOC_TEST
Remove-Item Env:MYCYBERAI_REAL_TEST
```

This uses a temporary database. The browser smoke test also covers Explorer search, level selection, default-disabled connection controls, responsive layout and the Teacher handoff. Real installed inventory and man-page results must remain unknown until the manual setup and later live verification are completed together.
Source-package metadata also maps binary package names to their official source documentation page (for example a `python3-*` binary package whose Kali page uses the source-package name). That mapping is validated, and retrieved content is stored against the selected binary entry with the original official citation.
The SSH transport is one request per process, not an idle persistent SSH socket. `connected` means the operator has successfully verified the helper and authorized subsequent structured reads in this application session; it is not a continuous liveness check. Each read verifies the host key again. Disconnect revokes that session and terminates any active process.

## Real Kali integration completed

See [LIVE_KALI_REPORT.md](LIVE_KALI_REPORT.md) for the live VM evidence, cancellation/restart checks, counts, document limits, browser checks, backup and preservation details. The dedicated account is now provisioned; real approved-protocol reads succeeded. This supersedes the earlier Phase 2 status saying live SSH was pending.

Use `Start-MyCyberAI.ps1` to start the app with Kali SSH, the laboratory and the live teacher off (the earlier version enabled SSH automatically; that was removed, and SSH now needs the explicit `-EnableKaliSsh` switch and separate authorization). It defaults to the original `data/chats.sqlite3`, where the verified catalog is already cached, and binds localhost before starting application tasks. Port 8000 currently has an existing v0.2 process; leave it running until you choose to stop it. The separate verified v0.3 instance is available at http://127.0.0.1:8876 with its own verification database.

## v0.4 Phase 1 — controlled laboratory foundation

Source implementation is ready for review; **the production server was not restarted** and **no lab execution account/credentials/privileges/topology were provisioned**. The v0.3 read-only account, helper, key and trusted-host configuration are unchanged. A v0.3 backend hides the new Laboratory tab until an explicitly approved backend upgrade.

Read [LAB_ARCHITECTURE.md](LAB_ARCHITECTURE.md) for data flow, target/approval rules, threat model, limits and evidence semantics; [LAB_SETUP.md](LAB_SETUP.md) for the dedicated execution-account/root-policy setup requiring approval; and [MITM_LAB_DESIGN.md](MITM_LAB_DESIGN.md) for future isolated-hotspot work that remains design-only.

Implemented now:

- Separate target registry with single private IPv4 scope, declaration, explicit ports/types, approval, revision, revocation and expiry. No default real target.
- Model/operator proposals, exact-plan operator approval, one-use execution, real runner protocol, deadlines, signed approvals and remote replay/stop handling. The model can propose only; sources cannot grant permissions.
- Bounded unprivileged Nmap host discovery/connect-port profiles. No scripts, raw/stealth/evasion scans, arbitrary flags or shell.
- Independent `mycyberai_lab` SSH identity, trust file and approval secret. The application never reuses RO/personal credentials for execution.
- Live event polling, raw evidence/exit/timestamps, structured summaries, explicit fixture/proposal/real-evidence labels, Teacher evidence drafts and global emergency stop.
- Tamper-evident hash-chained audit with fail-closed execution checks. This is not administrator-proof immutable logging.
- Non-executable bounded capture plans and offline classic-PCAP header/protocol summaries. Live capture, MITM, ARP/DNS manipulation, HTTP interception and topology/privilege changes remain blocked.

Review locally without enabling either SSH identity:

```powershell
Set-Location 'C:\Users\Example\Desktop\cybersecurity_AI'
$env:MYCYBERAI_DATABASE = "$PWD\data\lab-review.sqlite3"
$env:MYCYBERAI_LAB_ENABLED = '0'
$env:MYCYBERAI_KALI_SSH_ENABLED = '0'
$env:MYCYBERAI_RESEARCH_ONLINE = '0'
.\.venv\Scripts\python.exe scripts/run_local.py --port 8878
```

Open http://127.0.0.1:8878. Use a distinct unused port/database; do not restart or share the production database for review. The test review database may contain clearly declared loopback-only UI fixtures and cancelled proposals; no tool executed against them.

### Laboratory API

All endpoints use `/api/lab` and the existing localhost/host/origin/CSP boundary. Local callers are trusted operators; model text is not an HTTP caller.

| Endpoint | Behavior |
| --- | --- |
| `GET /dashboard` | Targets, plans, status, evidence provenance, kill state and audit integrity |
| `POST /targets` | Register pending target with id/ip/network/declaration/allowed_kinds/allowed_ports/expires_at |
| `POST /targets/{id}/authorize` | `{ "confirmation": "AUTHORIZE TARGET" }` |
| `POST /targets/{id}/revoke` | Revoke and stop affected work |
| `POST /proposals` | `{ "target_id": "...", "kind": "tcp_ports", "ports": [8080], "duration_seconds": 20 }` |
| `POST /runs/{id}/approve` | `{ "confirmation": "APPROVE", "plan_hash": "<exact displayed digest>" }` |
| `POST /runs/{id}/execute` | Consume one approval and dispatch only when separately configured |
| `POST /runs/{id}/cancel` | Stop or reconcile; inspect remote_stop confirmation |
| `GET /runs/{id}`, `GET /runs/{id}/events?after=0` | Results and cursor-paginated live audit events |
| `GET /runs/{id}/teaching` | Untrusted evidence for a Teacher draft; never an execution instruction |
| `POST /emergency-stop` | Global stop for lab, research and RO reads; never claims unconfirmed remote success |
| `POST /capture/plan` | Validate a bounded interface/target plan; always non-executable this phase |
| `POST /capture/analyze` | Authorized base64 classic-PCAP upload, max 2 MiB/500 packets; summary/hash only |

Lab environment variables are `MYCYBERAI_LAB_ENABLED=0`, `MYCYBERAI_LAB_USER=mycyberai_lab`, `MYCYBERAI_LAB_KEY_FILE`, `MYCYBERAI_LAB_KNOWN_HOSTS`, `MYCYBERAI_LAB_HOST_FINGERPRINT` and `MYCYBERAI_LAB_APPROVAL_KEY_FILE`. Missing fields fail closed. No secret contents belong in `.env`, source, prompts, SQLite or logs; use protected files and explicit provisioning approval. Existing Start-MyCyberAI.ps1 does not enable the lab.

Run tests without new dependencies:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --check static/laboratory.js
```

Existing `MYCYBERAI_REAL_TEST=1`, `MYCYBERAI_FEED_TEST=1`, and `MYCYBERAI_KALI_DOC_TEST=1` opt into local Ollama/official metadata regressions. `MYCYBERAI_LAB_LOOPBACK_TEST=1` additionally requires Linux and already-installed Nmap, then tests only an owned ephemeral loopback listener. It is not run on this Windows host. The Laboratory browser test uses the disabled review instance on port 8878 and performs no scan/capture. See V04_VERIFICATION.md for actual counts and limitations.

## Serious Mode ? Offensive Security Lab

Advanced, Expert and Research-grade teaching with persisted depth, Kali reference retrieval, expandable technical sections and Laboratory evidence handoff. Depth never changes execution permissions. See [SERIOUS_MODE.md](SERIOUS_MODE.md) for setup, API, verification and limits.

## Bounded autonomous Research Workspace

Persistent source-attributed comparison/hypothesis/report sessions, Advanced/Expert/Research-grade depth, strict budgets, restart recovery and independently approved Laboratory proposals. See [RESEARCH_WORKSPACE.md](RESEARCH_WORKSPACE.md) and the unexecuted [Kali provisioning approval plan](KALI_PROVISIONING_APPROVAL.md). Real Kali runner acceptance is still pending approval.
