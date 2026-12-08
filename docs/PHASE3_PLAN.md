# Phase 3 plan: Research Intelligence and Adaptive Learning (t80u)

Branch `feature/phase3-research-adaptive`, worktree `MyCyberAI-phase3`, created from `integration/milestone-a` at `5afbd10`.
Everything here is offline, deterministic and local. Nothing in Phase 3 contacts a model, a network, Kali, SSH or ADB, and nothing in it
executes a process. It adds no dependency (standard library, FastAPI and pydantic that the app already uses).

## Hard rules (inherited, unchanged)

- No change to security gates, approval requirements, the offline guard, the local-services gate, Q1 (BLOCKED) or any execution/consent path.
- Phase 3 modules must not import `subprocess`, `socket`, `os.system`/`os.popen`, `requests`, `httpx`, `urllib.request`, `http.client`, `asyncio`
  subprocess helpers or similar. `tests/test_phase3_static_safety.py` enforces this with `ast` for every file in `mycyberai/phase3/`.
- Tests run only under `tools/offline_guard/run_offline_strict.py`. `MYCYBERAI_ALLOW_LOCAL_SERVICES` is never set. No `browser_*.cjs`, server, Chrome or socket.
- The Ollama `server.log` `/api/chat` count must be the same before and after (34).
- Not merged, pushed, deployed, or opened as a pull request.

## Vocabulary used everywhere (UI, API, reports)

| Label | Meaning |
|---|---|
| SIMULATED | Produced by a seeded synthetic generator and a toy rule. Says nothing about a real system. |
| OBSERVED | Recorded locally from something that actually happened in this app: a local file that was ingested, a quiz answer the server checked, a lesson view. Observed is not verified and not mastery. |
| HEURISTIC | Computed by a keyword/overlap rule (topic class, evidence support, weak-concept flag). It can be wrong and is never proof. |

Every payload carries `graded: false`, `mastery_claimed: false`, `execution_enabled: false`, and the relevant label.

## What is reused, not duplicated

| Existing module | Phase 3 use |
|---|---|
| `question_intent.py` (`topic_root`, `classify`, `new_topic`, `keywords`, `tools_in`) | x.x reteach root; tokenising for evidence overlap |
| `modes.TEACHER_COMMANDS` | the x.x / simplify / explain again command set |
| `concept_mastery.py` (`progress`, `recommend_next`, `tool_concepts`, event log) | learner state per tool lesson; recommendations |
| `learning_workflow_quiz_attempts` table (server-recorded answers) | per-question and per-study-point performance for weak-concept detection |
| `lesson_quiz.QUESTIONS`, `curriculum_explanations.explanation()` (14 study points, three levels, simulated output, mistakes) | the only source of approved lesson content for paths and exercises |
| `answer_screen.py` wording ("heuristic, not verification") | same honesty style for evidence checks |
| `glossary.py` | beginner definitions in reteach plans |
| `api.py` local boundary middleware | all new routes are mounted in the existing app, so the host/origin/fetch-metadata checks apply. There is no bearer token in this app; the "token check" of other routes is this boundary. |
| existing Intelligence/research workspace (`mycyberai/intelligence`, `workspace.py`) | untouched. They do online-feed research. Phase 3 research is offline documents only and lives beside them. |

## Layout

    mycyberai/phase3/
      common.py        labels, caps, hashing, text normalisation, closed-payload helper
      research_ingest.py   manifest allowlist, safe file read, chunking with source spans, dedup, topic taxonomy
      research_db.py       own SQLite file, versioned schema, parameterised queries, append-only history
      research_evidence.py claim -> source-span linking, Facts / Uncertain / Unsupported summary
      research_service.py  ties ingest, database and evidence together for the dashboard (ingest by id only)
      adaptive.py          paths, weak concepts, deterministic exercises, x.x reteach plan, recommendations
      experiments.py       hypothetical experiment plans, synthetic data, simulated outcomes, reports
      dashboard.py         FastAPI router /api/phase3/*
    research_samples/      manifest.json + synthetic sample documents (hash-pinned)
    static/phase3-dashboard.js   textContent-only panel
    tests/test_phase3_*.py, tests/phase3_dashboard_ui.cjs

## Stages

1. **Research Intelligence Engine**: ingest only documents listed in `research_samples/manifest.json` (id, file name, SHA-256). Refuse: unknown id, path
   separators, traversal, absolute paths, symlinks and anything resolving outside the samples folder, files over the size cap, non UTF-8 or NUL text, hash mismatch.
   Chunks carry doc id, section, line span and hashes. Duplicates: exact (document hash) and near (word-shingle Jaccard). Topic classification by a documented keyword taxonomy.
   Claims are linked to source spans by lexical overlap (a heuristic). Summaries separate Facts (cited span, no hedging, numbers match), Uncertain (partial or hedged or
   possible contradiction) and Unsupported (no span). History is stored in `phase3_research.sqlite3` next to the app database (user_version 1).
2. **Adaptive Teaching Engine**: beginner / intermediate / advanced paths over approved lesson content; weak study points from server-recorded quiz answers;
   deterministic follow-up exercises quoted from approved content; x.x returns to the conversation's original concept root and restarts from the beginner opening;
   a forbidden-phrase test keeps wording from claiming mastery. The optional model hook is a disabled constant (`MODEL_HOOK_ENABLED = False`), never called.
3. **Experiment Planning**: three hypothetical, defensive templates with synthetic data from fixed seeds. Targets must be a `synthetic-*` label or a documentation range
   address (RFC 5737 / RFC 3849); real addresses and hostnames are refused. Same template + seed + parameters gives byte-identical plan and report (hash pinned).
4. **Dashboard**: `GET /api/phase3/dashboard` plus detail routes, and a panel in the chat view. Rendering uses `textContent` only.

## Security review and documentation

After stage 4: `docs/PHASE3_SECURITY_REVIEW.md` (path traversal, SQL injection, XSS, DoS sizes, forged events, network/exec imports), fixes with tests,
`docs/PHASE3_LIMITATIONS.md`, a journal entry in `DEVELOPMENT_JOURNAL.md`.

## Stop conditions

Anything that would need a service, a model, a network, an install, Kali, a push or a merge is not done; it is written down in the limitations file instead.