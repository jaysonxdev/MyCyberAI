# Phase 3 security review (t80u)

Scope: `mycyberai/phase3/*`, `research_samples/`, the `/api/phase3/*` routes mounted in `mycyberai/api.py`, `static/phase3-dashboard.js` and its page panel.
Method: read the code against the hard rules in `PHASE3_PLAN.md`, then hostile-input probes through the real routes and modules
(`tests/test_phase3_security.py`, 10 tests, plus the static AST test `tests/test_phase3_static_safety.py`). Everything ran offline under the strict guard.
This is my own review of my own code. It is not an independent review and does not replace one.

## Result

No Critical or High finding. Two issues were found and fixed (S-1, S-2). Four residual items are accepted or inherited and listed below.
The security gates, approval requirements, offline guard, local-services gate, Q1 BLOCKED status and execution/consent paths were not modified.

## Attack surface checked

| Area | What was checked | Outcome |
|---|---|---|
| Path traversal / file read | Ingest takes a document id or manifest file name, never a path. Probes: `..`, `/`, `\`, drive letters, UNC, `:stream`, NUL, trailing dot/space, 8.3 names, `CON`/`NUL`/`COM1`, wrong case. Symlinks, non-regular files, files resolving outside the folder, size/line/char caps, control characters, and hash mismatch are refused in `research_ingest.read_approved`. | All refused (HTTP 422, nothing read). Tampered sample refused by hash. |
| SQL injection | Every query is parameterised; table names are constants. Probes: quotes, `DROP TABLE`, `OR 1=1` in claims, ids, conversation ids. | No table created or dropped; ids are validated before use. |
| Stored / reflected XSS | The JSON API returns text as data. The panel builds nodes with `textContent` only; the Node DOM double throws on any `innerHTML`/unknown id. Probes include `<script>`, `<img onerror>`, quotes, RTL override, in titles, claims, evidence quotes, topics, exercises, experiment notes. | Rendered literally. Experiment notes are also sanitised server-side. |
| Mislabelled data | The panel shows `UNLABELED (treat as unverified)` for any label other than SIMULATED/OBSERVED/HEURISTIC, and refuses an experiment response not labelled SIMULATED. | Tested in Node. |
| Denial of service | Pydantic limits (claims 1..20, 300 chars each, notes, `values`, `records`), per-file caps, database row caps (200 docs, 3000 chunks, 5000 history, 2000 summaries, 20000 claim results). | Enforced; see S-1 and R-3. |
| Forged learning events | Weak points use only server-checked quiz rows. The browser cannot post answers through Phase 3; x.x plans come from server-saved messages. | Tested (forged row and events-API tests). |
| Execution / network | Static AST test: no subprocess, socket, os.system, requests/httpx/urllib, eval/exec, dynamic import, or write-mode `open()` in `mycyberai/phase3/`; import allowlist; negative controls prove the checker catches violations. Experiments are seeded `random.Random` with no clock, targets must be `synthetic-*` or RFC 5737/3849 documentation addresses, and `execution` flags are all false. | Pass. Real targets (`8.8.8.8`, `10.0.0.1`, `127.0.0.1`, `localhost`, URLs, shell text) refused. |
| Model use | `MODEL_HOOK_ENABLED = False`; route tests assert the fake model received nothing. | Pass. |
| Tamper evidence | `history` is append-only by trigger (UPDATE/DELETE raise). Plan, report and dataset hashes are canonical-JSON SHA-256; a modified plan is refused by `run_plan`. | Pass. |
| Schema | Own file `phase3_research.sqlite3`, `user_version=1`, newer versions refused (`SchemaTooNew`); reads never create the file. | Pass. |

## Findings

**S-1 (Medium, fixed).** Every refused ingest was written to the research history, including arbitrary ids from the caller (sanitised, but unbounded in number).
A page could fill the 5000-row history with junk. A full history does not block work, but it would hide real history. Fix: refusals are stored only for ids the
manifest names, once per document and reason (`ResearchService._log_refusal`, `ResearchDB.has_history`); unknown ids store nothing and do not even create the database.
Tests: `test_refusals_of_unknown_ids_are_not_stored_and_known_ones_once`, `test_hostile_ids_never_reach_the_filesystem_or_sql`, updated research tests.

**S-2 (Low, fixed).** The panel converted an empty seed field with `Number('')`, which is 0, so an empty field silently sent seed 0.
Fix: seed must match `^[0-9]{1,10}$` and be at most 4294967295, otherwise nothing is sent. The Node test caught it.

**R-1 (Info, inherited).** There is no bearer token in this app. The new routes rely on the existing `local_boundary` middleware (loopback host, Origin/Referer/Fetch-Metadata);
a foreign Origin gets 403 in the route tests. I did not add a second mechanism. Any local client that the middleware admits can call the two write routes, which only
write the Phase 3 research database.

**R-2 (Info, inherited).** The GET routes call `concept_mastery.ensure()`, which idempotently creates the empty `concept_events` table in the main database if missing (the same as the
existing concept routes). No rows change; the test pins that.

**R-3 (Low, accepted).** A local client can record claim checks until the 2000-summary cap, after which further checks return 409 (reading and non-recorded behaviour are unaffected).
Nothing is deleted automatically. Cleanup is by the owner removing `phase3_research.sqlite3`, which is only a research cache.

**R-4 (Info, inherited).** Request body size is not limited at the transport layer (framework behaviour for every route); Pydantic limits apply after parsing.

## Not verified here

- No browser, server, socket or real HTTP client was used. Routes were exercised with the in-process FastAPI test client, the UI with a Node DOM double, so real-browser rendering and
  CSS were not checked (`browser_*.cjs` need the owner's approval).
- No independent reviewer has read this code. Recommended before any release.
