# Milestone B: Teaching Intelligence - gap analysis and plan

Branch `feature/milestone-b-teaching` (from `feature/windows-xx-reteach` 22c8844). Offline only: no model, network,
Kali or tool execution. All model traffic in tests is a fake or `httpx.MockTransport`.

## What already exists (reused, not rebuilt)

| Area | Existing code | Decision |
|---|---|---|
| Studio topic routing / follow-ups | `kali_desktop/studio_teaching.resolve` (topic aliases, `FOLLOWUPS`, unsupported-detail refusal), `limitation` | Untouched. New shared module only adds *intent* (what kind of ask), not topic routing. |
| Studio structured lessons | `studio_teaching.structured`, `kali_desktop/curriculum.TOPICS` (16 topics, roadmap order) | Reused as curriculum order and as authored text the new screens must not false-positive on. |
| Plain-chat prompt | `modes.system_prompt`, `TEACHER_COMMANDS`, `RETEACH_RULE` (x.x, t72u), `api.messages_for` | Extended with one optional `extra` guidance string; x.x logic untouched. |
| Demonstration refusal/simulation | `supervised.demo_intent`, `natural_plan_answer`, `live_unavailable_answer` | Kept as the first router in `api.py`. The new intent classifier only guides model-bound turns and agrees with it on "demonstrate ..."/"show me a demo". |
| Fabricated-execution screen | `workflow_teacher_response.unsupported_execution_claim`, `unsupported_tool_claims`, `overclaims_capability`, `valid_teacher_response` | Extended in place (new fabricated-tool-output check added to `valid_teacher_response`); existing patterns and regression sentences untouched. |
| Level differentiation | `text_similarity`, `levels_undifferentiated`, `level_structure`, `lesson_reuse` | Untouched. |
| Quizzes | `lesson_quiz` (questions, `check_answer`: "nothing is graded, recorded or run") | Untouched; the mastery tracker is a separate, explicit opt-in event log. |
| Progress | `lesson_progress` / `lesson_study_state` / `lesson_activity` (opened/reviewed log, `mastery_claimed: False`), `kali_desktop/store.desktop_progress` | Untouched. New table is separate and append-only. |

## Gaps closed in this milestone

1. **Intent** - nothing classified conceptual / practical / troubleshooting / demonstration. New `mycyberai/question_intent.py`
   (pure functions, shared by Windows plain chat; importable by Studio).
2. **Beginner glossary** - prompts said "define terms" but no data. New `mycyberai/glossary.py`; host/port/service/probe/process/
   working-directory definitions reuse the exact curriculum wording (pinned by a test).
3. **Follow-up context** - plain chat carried only x.x's original question. `question_intent.is_followup` + `turn_guidance` now
   attach the previous question for "what does that flag do?" style asks.
4. **Accuracy** - existing screens catch execution *claims* but not output *shaped like* tool output (nmap port table,
   volatility banner, binwalk table) and nothing checked relevance or absolute claims. Added `fabricated_tool_output`
   (in `workflow_teacher_response`, wired into `valid_teacher_response`) and `mycyberai/answer_screen.py`
   (irrelevance, absolute claims, composed `screen`).
5. **Progression** - no per-concept understood/confused signal. New `mycyberai/concept_mastery.py` + routes.

## Design notes / constraints honoured

- Milestone A states "not a grade, not mastery". The tracker therefore reports *study signals*
  (`not_started`, `in_progress`, `confused`, `understood`) with `graded: False`, `mastery_claimed: False`.
- Append-only: SQLite triggers abort UPDATE and DELETE on `concept_events`.
- No PII: rows are `(topic, event, timestamp)` only. Topics are curriculum ids.
- No conflicts with existing work were found; nothing needed to be stopped.

## t75u follow-up: four remaining issues (x.x root, accuracy in chat, real progress signals, Studio intent)

Status words: **development complete** and **locally validated** (offline, strict guard, simulated Ollama). Not integrated, not deployed, not live-tested against a real model.

1. **x.x returns to the original concept.** `question_intent.topic_root(user_texts)` finds the root of the current topic: the first ordinary
   message after a reset. Follow-ups, teacher commands (x.x, show example, practice ...) and in-topic drill-downs on the same tool never move it.
   A reset happens on an explicit marker ("new topic: ...", "switch topics", "different topic") or on a new ordinary concept question
   (a different tool, or a conceptual opener with no follow-up shape). Plain chat feeds the root into `turn_guidance` and the reteach prompt. Studio keeps
   `root_topic / root_focus / root_question` in `teaching_context` (`studio_teaching.next_root`), `resolve` falls back to the root when the library
   lost the last concept, and `cpu_inference` names the root question when it reteaches. One older test that pinned "x.x reteaches the last question"
   was updated to the new, intended behaviour.
2. **Accuracy checks in real responses.** `answer_screen.assess` returns a closed report (`checked`, `flagged`, `flags`, `verified: False`, `method: heuristic`,
   `message`). Plain chat screens the finished stream text and sends the report in the `done` event (no extra event, so the stream order is unchanged) and
   stores it in `message_accuracy` (returned as `message.accuracy` in history). Studio screens only the model's own words (not the app's notes or
   retrieved excerpts) and puts a visible warning first when flagged. Offline authored lessons get an `unchecked` report. Wording never says "verified";
   a clear result says it found no flags and that this is a heuristic, not a verification. A screen error degrades to `unchecked`. UI: `static/accuracy.js`
   (alert for a flag, quiet status otherwise) and `StudioUI.accuracyNotice`.
3. **Progress from real interactions.** `concept_mastery` now also tracks the seven tool lessons as `tool:<id>` concepts. Signals are recorded on the
   server: a lesson open/review (`lesson_progress.record_visit`) is `lesson_viewed` (in progress only); a checked practice answer
   (`learning_workflow.answer_quiz`) is `quiz_incorrect` when wrong, and `quiz_correct` only when it completes the pass, meaning the latest answer to
   every question of the beginner level and of every level the learner has attempted is correct (once per pass); x.x on a tool concept is
   `reteach_requested`. In Studio, `/api/lessons`, `/api/quiz` and a chat reply update the 17 roadmap topics the same way (a Studio quiz has one
   question, so one correct answer is its pass; the dashboard already said "not mastery certification"). Browser-posted `quiz_correct` / `quiz_incorrect` are
   refused with 403, so the browser can only report a view or a reteach request. Displaying an answer, a chat reply or a quiz request never marks
   understood. Failures in the signal path are logged and never break the lesson, quiz or chat reply. The lesson UI shows the signal with the answer
   feedback ("in progress (1 of 2 ...)", "practice set passed ... not a grade").
4. **Studio intent classification.** The shared `question_intent.classify` now decorates Studio turns: a closed `intent` field in the chat response, a short fixed
   intent hint in the Ollama prompt (only for ask/follow-up actions, only if the byte budget has room, chosen from the label, never copied from the learner),
   a "Nothing was run ..." note when the learner asks to run something, and a small UI label for non-concept intents. Routing (`resolve`), offline lesson text,
   the quiz flow, lesson start and the plain-chat "show me" demo router are unchanged (tests compare route/topic/markdown with the execution flag forced off).

Tests added: `test_topic_root`, `test_accuracy_integration`, `test_concept_progress`, `test_studio_intent`, `tests/accuracy_ui.cjs`; extended `learning_studio_ui.cjs`
and `kali_curriculum_ui.cjs`.

Known limits: all screens and the intent classifier are keyword heuristics. They can miss a wrong answer and can flag a correct one, so the warning
asks the learner to check. The root rule is a heuristic too: a one-word new concept ("hash functions") may count as a follow-up. A Studio quiz is one question, so
its "understood" is weaker than the tool-lesson pass. Nothing here was run against a live model, so real Qwen output may trip the screens differently.
