# MyCyberAI v0.5 teaching experience

Implemented locally; the production server was not stopped/restarted and its database was not opened for migration in this task. Gate A/B/C approvals, lab configuration, disabled collector and frozen deployment artifacts unchanged.

## Changes

- Independent explanation depth: Quick, Deep (default), Mastery. Existing Beginner/Intermediate/Advanced levels and Serious advanced/expert/research-grade technical depth remain separate settings. Per-conversation depth persists across restart. Legacy clients default to Deep.
- Adaptive lesson prompts cover foundations, mechanisms, flows, real-world scenarios, safe worked examples, line-by-line explanations, expected versus observed results, troubleshooting, tradeoffs, defense and verification when relevant. Beginner no longer implies a five-sentence ceiling. x.x/simplify still gives a short, simpler explanation of the same concept and a comprehension question.
- Broad-topic syllabus/chapter guidance plus Previous chapter, Continue lesson and Next chapter controls. Navigation requires an existing completed lesson. Four consecutive Continue requests maximum before selecting a chapter/asking a focused question. Context preserves the original topic, a bounded recent window and heads/tails of long messages rather than dropping the entire last answer. Errors/interrupted answers stay out of model context.
- Ollama teaching budgets: Quick1,024, Deep4,096, Mastery6,144 generated tokens; teaching context16,384. Research-workspace structured generation keeps its existing2,048/8,192 options. Recorded upstream done_reason and local character limits make truncation visible and available for manual continuation, without automatic runaway requests. Character bounds8,000/32,000/48,000, with citations/proposal footer appended separately. Long generation may be slower on qwen2.5:7b.
- DOM-only Markdown rendering supports backtick/tilde and indented fences, partial streamed fences, copy buttons, basic syntax colors, headings, paragraphs, ordered/unordered lists, blockquotes, tables, inline code/emphasis and HTTP(S) links. Raw HTML remains literal text; no model HTML parsing, remote images or arbitrary language class injection. Serious expandable sections respect code-fence boundaries. Stream rendering is coalesced with animation frames.
- Additive/idempotent SQLite migration adds conversations.explanation_depth and messages.finish_reason. No rows/messages removed or rewritten. A normal new-version startup applies this migration to the selected database; take a consistent SQLite backup before intentionally updating the production instance. Do not copy a live WAL database as an ordinary standalone file.

## Verification

- New backend regressions: **9 passed** (depth/level combinations, Serious setting separation, persistence/validation, long-answer bounds, continuation limit/context, tiny context budgets, simplification/safety rules, Ollama budget/finish reason, legacy-schema migration).
- Full offline Python suite: **263 run, 254 passed, 9 skipped, zero failures/errors**. Existing history, research, lab and safety tests retained. Logs: artifacts/teaching-v05/.
- Node tests exercise real renderer and Serious section splitter against indented/open fences, all streamed prefixes, safe literal HTML/links, tables/headings/lists/inline code and syntax spans. PASS. JS syntax checks passed.
- Separate independent reviewer: **PASS FOR OFFLINE IMPLEMENTATION REVIEW** after fixes to saved-chat navigation, small context bounds, Research depth contradictions and Serious closing-fence alignment. Reviewer independently ran9 backend tests and Node renderer regressions. No reviewer edits.
- Native headless Chrome fixture attempted without a server/model, but blocked by GPU subprocess STATUS_ACCESS_DENIED/access restrictions and fatal GPU initialization. No sandbox bypass attempted. Tests/browser_v05_offline.py is retained for operator execution in a permitted environment; visual/native DOM acceptance is UNVERIFIED here.
- All23 collector-freeze inputs,14 current candidate inputs and frozen baseline manifest matched. Existing runner/guard changes in the working tree predate this task and were not modified by it. No Kali, real SSH, scans, package installation or live model calls.

## Startup / manual acceptance

Do not restart production on8000 automatically. To review independently in an ordinary PowerShell terminal, use the existing environment and a fresh evaluation database:

```powershell
Set-Location 'C:\Users\Example\Desktop\cybersecurity_AI'
$env:MYCYBERAI_DATABASE = Join-Path $env:TEMP ('mycyberai-v05-' + [guid]::NewGuid().ToString('N') + '.sqlite3')
$env:MYCYBERAI_RESEARCH_ONLINE = '0'
$env:MYCYBERAI_KALI_SSH_ENABLED = '0'
$env:MYCYBERAI_LAB_ENABLED = '0'
.\.venv\Scripts\python.exe -B -m uvicorn app:app --host 127.0.0.1 --port 8001
```

If8001 is occupied, stop that launch and select another unused localhost port; do not stop an unrelated process. Open http://127.0.0.1:8001/. Ollama must already be available locally with the configured model; this procedure does not install/start it. Clear the temporary environment overrides by closing that evaluation terminal. Existing8000 database/service remain independent. No upgrade deployment is performed by these instructions.

Manual acceptance: compare the same question at Quick/Deep/Mastery and Beginner/Advanced; request a complete networking syllabus, continue a truncated chapter, navigate chapters, reopen history, simplify with x.x, inspect tables/fences/copy buttons, stop generation and recover from offline Ollama. Confirm execution indicators remain disabled. Real lesson quality, factual accuracy and layout need this permitted model/browser review.

## Known limitations

- Chapter navigation is prompt/history guided, not a deterministic curriculum planner with a guaranteed complete syllabus. The model may repeat/skip content; shortened context is explicitly marked, and the learner can request a named chapter. No claim that one response exhausts a topic.
- Context accounting uses bounded characters as a token heuristic; uncommon languages/code and model-specific templates can still consume a larger token window. No tokenizer dependency added. Continuation is manual; HTTP errors/cancellation preserve partial output but are not silently auto-retried.
- Syntax coloring is a small lexical highlighter, not a full language parser. Markdown is a safe subset, not complete CommonMark: nested list layouts, embedded HTML, images and advanced math are not supported. Extremely long outputs still require re-rendering the accumulated bounded text.
- The model has no new web or execution tools. Existing retrieval can supply citations and cached inventory; it cannot prove a new experiment ran. Safety/permission boundaries remain server-enforced, not granted by depth or prompts. Factual depth and citation correctness require human verification.

The earlier Gate A consolidation request was superseded by this incompatible v0.5 development request before its proposed consolidated Bash script was implemented. No Gate readiness improvement or activation is claimed by this teaching upgrade.
