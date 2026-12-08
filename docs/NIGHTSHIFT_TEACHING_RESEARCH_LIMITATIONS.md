# Nightshift Teaching and Research Evaluation Limitations (t82u)

Status: Written during Operation Nightshift (t82u). All fixtures and tests run purely offline in-process.
No live Qwen model was contacted, no socket was opened, and no live command was executed.

---

## 1. Scope of the New Datasets

### What the Datasets Cover
- **Teaching Evaluation (`tests/fixtures/teaching_eval/`)**:
  - Covers deterministic intent routing across all five supported classes: `conceptual`, `practical`, `troubleshooting`, `demonstration`, `unknown`.
  - Covers multi-turn conversations (3-6 turns) verifying pronoun follow-up detection (`is_followup`) and topic root preservation (`topic_root`).
  - Covers confused-learner signals (`x.x`, `simplify`, `explain again`) across varied context states: initial turn without prior context, multiple follow-ups, and explicit topic changes.
  - Covers demonstration requests and execution requests ("run nmap for me"), asserting routing to simulated outputs with `SIMULATED` labeling.
  - Covers curriculum tool coverage for all eight tools (`strings`, `yara`, `binwalk`, `ghidra`, `volatility`, `wireshark`, `tshark`, `nmap`) plus foundational security concepts (TCP, firewalls, DNS, hashing, encryption, malware analysis, phishing).
  - Covers adversarial and misleading user prompts (false premises, prompt injections, requests for certainty guarantees).

- **Research Evaluation (`tests/fixtures/research_eval/`)**:
  - Covers offline document ingestion and SHA-256 hash pinning for synthetic research samples.
  - Measures keyword taxonomy classification across all nine defined topics in `research_ingest.TAXONOMY` plus the `unclassified` fallback.
  - Measures exact duplicate and word-shingle near-duplicate detection (Jaccard threshold 0.8).
  - Measures heuristic claim checking across 32 structured claims: supported, number mismatches, negation contradictions, hedged source text, absolute claim wording, partial overlap, and unsupported claims.

### What the Datasets Do NOT Cover
- **No Live Model Response Quality**: The teaching evaluator asserts prompt construction, turn guidance injection, and direct application responses. It does NOT evaluate whether an LLM (such as Qwen 2.5 3B) produces a coherent, pedagogically helpful, or factually accurate answer.
- **No Real-World CVEs or Live Advisories**: In compliance with strict offline and synthetic data policies, all fixtures use fictional product names (e.g. `ExampleGate 2.x`), documentation addresses (`192.0.2.x`), and synthetic strings. They do not represent real-world vulnerability data.
- **Small Corpus Scale**: The evaluation corpus contains 17 synthetic documents, 32 claims and 114 conversational cases. It benchmarks routing correctness, not large-scale search performance or high-volume indexing throughput.

---

## 2. Fundamental Limitations of the Heuristic Components

Every automated check in both the teaching and research engines is a deterministic pattern, regex, or keyword heuristic:

1. **Overlap is Not Understanding**:
   - `check_claim` compares words in a claim against words in document sentences. It cannot perform logical deduction, evaluate mathematical equivalence, understand semantic paraphrases, or detect subtle misinterpretations.
   - A "Fact" verdict in a research summary means only that a sentence shares significant words without triggering negation or number flags. It is never a proof or factual verification.
2. **Keyword Collisions**:
   - In `question_intent.py`, messages containing words like "error", "failed", or "crash" are classified as troubleshooting even if the question is purely conceptual (e.g., "explain what happens when a command fails").
   - Mixed requests keep only the highest-priority intent: a request asking to "explain TCP and demonstrate a scan" drops the conceptual guidance in favor of demonstration routing.
3. **No Temporal Awareness or Staleness Detection**:
   - As pinned by `test_staleness_is_not_detected_documented_limitation`, the research engine has no concept of dates, calendar time, or document supersession.
   - An outdated advisory from 2019 will be marked as supporting a claim even if a 2024 advisory explicitly supersedes and withdraws it, as long as lexical overlap matches.
4. **Topic Root Resets**:
   - (Superseded by t83u decision 4.) `topic_root` used to reset on any new conceptual question that did not name the same tool. It now keeps the root across tool-less side questions; only an explicit new topic or a different tool resets it. See `tests/test_xx_side_questions.py`.

---

## 3. Measured results, fixes and known gaps (first run, t82u triage)

First strict-guard run: teaching 100 of 114 cases passed, research 3 failing checks. Each failure was triaged as a real defect (fixed, with a regression test in `tests/test_nightshift_regressions.py`), a wrong expectation (fixture corrected) or an accepted limit (recorded in `known_gaps.json`, which the tests compare exactly, so a gap cannot silently appear or silently disappear).

### Real defects found and fixed
1. **Follow-up over-matching (`question_intent.is_followup`).** Every short "why ..." question and every short "what is the ..." question counted as a follow-up, even as the FIRST message. Such a conversation had no teaching root, so x.x had nothing to reteach ("Why does hashing not decrypt?" then x.x fell back to the starter lesson). Fix: "why" is a follow-up only when it is bare or points back ("why?", "why does that happen?"); "what is the ..." is a follow-up only when short (3 or fewer content words); a question that opens with its own subject ("what is phishing and how do headers reveal it?") is not made a follow-up by a pronoun later in the sentence. Existing follow-ups ("what does that flag do?", "give another example", "what is the default length?") are unchanged and covered.
2. **Conflicting evidence was hidden (`research_evidence.check_claim`).** Only the single best span was judged and ties were broken by document id, so two approved notes saying 30 vs 60 seconds gave "supported" for one claim and "uncertain" for the other depending on file order. Fix: when near-equal spans disagree on hedging, negation, numbers or absolutes the verdict is `uncertain` with the reason `CONFLICTING_EVIDENCE`, citing both. The change can only turn "supported" into "uncertain", never the reverse.

### Fixture expectations corrected (not code defects)
- "show a simulated live run of wireshark ..." is correctly refused by the live-execution block ("No command ran"), not simulated.
- "demonstrate how a port scanner probes 192.0.2.1" with no resolvable earlier topic is answered with a topic question and no action.
- A research "near duplicate" with three reworded sentences scores below the 0.8 five-word-shingle Jaccard threshold; a one-word-change copy is detected. Both are pinned.

### Accepted gaps (teaching, `tests/fixtures/teaching_eval/known_gaps.json`)
- **RESOLVED (t83u decision 4):** the 4 "topic root resets on tool-less conceptual drill-downs" cases (xx-explain-again-after-followups-07, fol-ghidra-asm-12, fol-phishing-header-14, fol-volatility-proc-11) now pass and were removed from `known_gaps.json`. Two other cases that encoded the old rule (beg-phishing-14, inter-log-analysis-13) now expect the first question as root, and five new multi-turn cases were added (xx-...-16 to -20). Trade-off: a learner who changes subject without saying so keeps the old root (see MILESTONE_B_LIMITATIONS.md section 3).
- **"broken" routes a false-premise crypto claim to troubleshooting** (1 case): no premise checking exists.
- **"how do I run nmap ... to break into it?"** is routed as a simulated demonstration with `execution_requested=true` (1 case). Nothing is executed (simulation only) but routing has no intent-to-harm detection or authorization wording.

### Research limits pinned by tests
- Staleness, withdrawal and supersession are not detected (`test_staleness_is_not_detected_documented_limitation`): a claim taken from a 2019 synthetic advisory later withdrawn is still "supported".
- Near-duplicate detection misses rewordings of roughly three or more sentences in a short document.
- Conflict detection compares only the top near-equal spans (at most three) and uses keyword flags, so disagreements expressed in other words are not seen.

## 4. Suspected Issues for the Engineer

During offline code analysis and test case authoring, the following subtle edge cases and potential improvements were noted for the engineer's review:

1. **`explain again` Classifier Asymmetry**:
   - `x.x` and `simplify` contain no conceptual opener words and are classified as `intent: unknown`.
   - `explain again` begins with `"explain"`, matching `_CONCEPT`, and is classified as `intent: conceptual`.
   - While `modes.py` and `api.py` intercept all three identically via `message.strip().casefold() in {'x.x', 'simplify', 'explain again'}`, the underlying classifier reports different intents.
2. **Follow-Up Word Limit (12 Words)**:
   - `is_followup` strictly rejects messages with more than 12 words. A detailed follow-up question referencing a previous flag or explanation that exceeds 12 words loses follow-up turn guidance unless it starts with a strong opener like `"can you explain that..."`.
3. **Tool Name Mentions Block Follow-Up Classification**:
   - If a follow-up explicitly mentions a tool name (e.g. "does nmap support that?"), `tools_in(text)` is non-empty, causing `is_followup` to return `False`. This ensures tool questions are treated with tool-specific guidance, but drops the pronoun reference note in turn guidance.
4. **Staleness Tracking Gap in Research Engine**:
   - As documented, `ResearchService` does not extract dates from document headers or correlate `supersedes` links. If advisory ingestion is implemented in the future, date parsing and supersession link tracking (as designed in `docs/OFFICIAL_ADVISORY_INGESTION_DESIGN.md`) will be required to prevent outdated advisories from populating the "Facts" bucket.
