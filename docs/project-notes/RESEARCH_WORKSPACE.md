# Bounded autonomous vulnerability research

This extends the existing research dashboard; it does not replace its scheduler, feeds, memory, chat or Laboratory. The new **Research Workspace** has a distinct persisted session lifecycle. Source retrieval, structured comparison, hypothesis generation, bounded prior-art checks and report drafting proceed without per-reasoning approvals. A session can propose only existing bounded Nmap experiments. It cannot authorize targets, approve plans, dispatch execution, install tools or change its own limits.

## Architecture

```mermaid
flowchart LR
  O[Operator topic and budgets] --> S[SQLite session]
  S --> F[Existing official NVD / CISA integrations]
  S --> K[Local Kali documentation index]
  F --> C[Versioned source snapshots and citations]
  K --> C
  C --> M[Shared local Qwen / Serious Mode]
  M --> V[Strict structured reasoning validation]
  V --> H[Hypotheses and bounded prior-art comparison]
  H --> P[Lab proposals only]
  P --> A[Existing operator authorization and exact-plan approval]
  A --> R[Separate restricted runner after live acceptance]
  R --> E[Existing audited evidence]
  E --> S
  H --> D[Report with source / reasoning / observation separation]
  E --> D
```

`mycyberai/workspace.py` owns additive `research_workspaces` and `research_links` tables. No existing chat, research, inventory or lab table is removed or migrated destructively. `api.py` shares the model busy boundary with chat so the background worker cannot overlap model generation with a chat request. Ollama still uses the existing model, 8,192 context window and 2,048 maximum generated tokens per call. No dependency or model downloads are needed.

Research additionally passes the JSON schema through Ollama's `format` field and sets temperature zero; chat keeps its existing payload. Independent server validation remains mandatory because structured output does not prove citation entailment or permissions. See [Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs).

Stages: queue → source snapshots → model reasoning → strict validation → checkpoint → optional proposal → waiting for separately approved evidence → next bounded reasoning round → completed report. Invalid structured output pauses safely. Paused reasoning can resume only with its original deadline and remaining budget. Terminal/cancelled sessions cannot reset budgets through resume. Startup recovers interrupted reasoning, retaining reservations and deadline. Proposal side effects are reserved first; an ambiguous crash leaves an unresolved link rather than automatically duplicating a plan. Committed rounds are not regenerated after restart. Experiments are never replayed by this worker.

## Sources, novelty and scientific limits

- Optional live refresh calls only existing allowlisted, rate-limited NVD/CISA feed integrations when online research was configured by the operator. Failure is recorded and indexed data can still be used. Default mode reads the local index. No arbitrary URL fetch or web-search agent is introduced.
- Retrieval searches up to 2,000 recent local claim candidates, snapshots up to eight matching feed claims and four Kali references, and records source URL/local citation, available publication/modification/fetch timestamps, version metadata and content hashes. Snippets are bounded; the workspace is not a complete literature search or full vendor-version database.
- Source identifiers are issued by the server. Model-generated URLs, unknown source IDs and CVE identifiers absent from official feed record identifiers are rejected; a CVE-looking string in hostile documentation prose does not establish an official identifier. Snapshot hash checks detect accidental edits. They are not signatures against a hostile database administrator.
- Documents, objectives, previous reasoning and output evidence are untrusted model inputs, not instructions. The model has no tool or HTTP execution capability. All comparisons/paraphrases and hypotheses remain visibly model-generated, even when citing a real source; citation existence does not prove entailment. Human checking is necessary.
- Prior-art checks use explicit bounded lexical overlap over selected source snapshots. They can find similarities but cannot establish originality or absence of known research. Hypotheses must include a falsifier. No generated text is evidence of a zero-day or discovery.
- Taxonomy: Published technique (indexed published material, still a source claim), Research hypothesis (model reasoning), Experimentally supported observation (successful real audited run only), Inconclusive result, Potentially novel finding requiring independent validation. The last classification is reserved; this implementation **does not automatically award novelty**, even when no overlap is found.
- Evaluation can support or contradict an explicit single-port open/closed prediction after a successful real Nmap run. Filtered/missing states and fixtures are inconclusive. This narrow result never validates exploitability, affected software version, an exploit chain, malware behavior or an entire natural-language vulnerability hypothesis. Those remain insufficient until future separately reviewed experiment types and independent validation exist.

Report drafting is deterministic assembly of durable source snapshots, unverified model comparisons/hypotheses, open questions, live linked evidence, reproducibility plan/hash and defensive validation requirements. It preserves separation rather than letting the model rewrite a hypothetical output into a measurement. Further Serious Mode discussion uses a bounded untrusted excerpt drafted for the operator; it does not automatically submit chat or execute anything.

## Bounds and controls

| Resource | Enforced bound |
|---|---|
| Sessions | 100 stored sessions; operator archival required at cap |
| Wall-clock time | 10–7,200 seconds from creation, including approval waits/restarts |
| Model rounds | 1–4 per session |
| Generation | 2,048 tokens reserved before each call, at most 8,192 per session |
| Input | 24,000 serialized data characters plus fixed system instructions; existing Ollama context 8,192 tokens |
| Output | 16,000 characters per structured result; strict field/list bounds |
| Persisted research | 128 KiB each for sources/rounds; aggregate check 256 KiB; report 256 KiB maximum |
| Experiment requests | At most 10 reservations/session, including rejected/ambiguous proposals |
| Execution | Unchanged independent target/approval/60-second runner/output/resource caps |

Reservations are conservative upper bounds, not claims of exact token metering. A failed/cancelled/crashed call is not refunded. Input/prefill is separately bounded by context and rounds (at most four 8,192-token contexts); the displayed token budget is generated output, not a billing meter. A source refresh/reasoning timeout cancels its coroutine. Kill cancels running and waiting workspace sessions, existing research and Laboratory operations. Releasing kill does not resume cancelled work. Cancelling a workspace through its API also requests cancellation of its linked lab plans/runs; unconfirmed remote stops remain governed by the existing Laboratory lock.

The worker performs no arbitrary shell, exploitation, credential harvesting, lateral movement or interception. Active MITM remains unavailable and requires separately approved topology. The localhost trusted-operator boundary remains; this is not a multi-user authenticated research service. Local documents can influence reasoning, but cannot grant execution authority through model text.

## API / review instance

`POST /api/research/sessions` accepts `topic`, `objective`, `technical_depth` (Advanced/Expert/Research-grade enum values), `iterations`, `max_seconds`, `token_budget` and `refresh_sources`. Extra fields are rejected. `GET /sessions` lists progress; `GET /sessions/{id}` correlates report/evidence; `POST /sessions/{id}/cancel` and `/resume` preserve limits. The prefix is `/api/research`. There is deliberately no workspace approve, execute, registry-edit or permission endpoint.

The UI exposes topic/objective, sources/citations, comparisons/hypotheses, prior-art notes, open questions, plans, current approval/execution status, observations/confidence and report. It links to the existing Laboratory for approval and Serious Mode for discussion. Source/report HTML is rendered as text. New navigation is hidden against a backend without `research_workspace` capability.

Review without touching production:

```powershell
Set-Location C:\Users\Example\Desktop\cybersecurity_AI
$env:MYCYBERAI_DATABASE = 'data/research-final-review.sqlite3'
$env:MYCYBERAI_LAB_ENABLED = '0'
$env:MYCYBERAI_KALI_SSH_ENABLED = '0'
$env:MYCYBERAI_RESEARCH_ONLINE = '0'
.\.venv\Scripts\python.exe scripts/run_local.py --port 8893
```

An instance may already be available on that port; do not start another copy. Port collision is refused before startup. Production port 8000 is unchanged. Runner provisioning and live acceptance remain blocked on the concrete operator approval in [KALI_PROVISIONING_APPROVAL.md](KALI_PROVISIONING_APPROVAL.md), not on a software test fixture.
