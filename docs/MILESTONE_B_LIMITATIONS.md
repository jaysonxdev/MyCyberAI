# Milestone B: limitations of the heuristic components

Status: written for the independent review (t76u). Nothing here is merged or deployed, and none of it has been tried against a real Qwen answer.

**Read this first.** Every component below is a deterministic pattern or keyword check. None of them understands the text, none of them
checks facts, and none of them can guarantee that an answer is correct, safe, relevant or that a topic was learned. A clear result means
"these patterns did not fire", never "this is right". The product wording already says so (`verified` is always `false`, the no-flag note
says it cannot confirm correctness); this document explains why and shows the known failures. Each failure listed here is pinned by a
test in `tests/test_milestone_b_limits.py`, so the document and the code cannot drift silently. If a heuristic improves, that test fails
and the section must be updated in the same commit.

What the heuristics never do: run a command, open a network connection, grant permission or change what the tutor is allowed to do. They only
(a) add a prompt hint, (b) add a visible note or warning, (c) choose which concept an "x.x" goes back to, or (d) record a study signal.

## 1. Answer screen (`mycyberai/answer_screen.py`, `fabricated_tool_output` in `mycyberai/workflow_teacher_response.py`)

**What it does.** After a model reply is complete, it looks for: an execution claim ("I ran ..."), tool output with no simulation label
(nmap-style port table, `Starting Nmap`, volatility/binwalk headers, "here is the actual output"), a tool claim the lessons do not support,
a claimed capability the app lacks, a few absolute phrases ("100% secure", "cannot be hacked"), and answers that share no significant word
with the question, the previous question or the topic title. A flag shows a visible warning above or below the answer and is saved with the
message. Where it runs: plain chat (model text only, not the header, footer or fixed notes) and Studio replies from the local model.
Where it does not run: authored offline lessons, fixed application replies, direct answers (clock, research), unfinished or failed streams,
and any text the screen itself failed on (those show "unchecked").

**Cannot detect (false negatives).**
- A confident wrong fact: "Nmap is a password hashing algorithm created by Microsoft in 1999" passes, because there is no fact source.
- Guarantee wording outside the listed phrases: "totally undetectable by any firewall" passes; "completely undetectable" is caught.
- An off-topic answer that happens to reuse one word of the question ("Nmap" as a word in a pasta answer) passes the relevance check.
- An instruction to run a tool ("execute nmap -sV and the tool will show you the versions") is not an execution claim; only claims that something *was* run are.
- Subtle errors in numbers, flags, ports or versions, and anything that is plausible but made up.

**Wrongly flags (false positives).**
- A correct answer in different words: "It maps the hosts and services that respond on a network." for "what is nmap" is flagged irrelevant (no shared word of five letters).
- Example output labelled in words the screen does not recognise ("this is only a teaching example of nmap output") is flagged as unlabelled tool output.
  Recognised labels include simulated, illustrative, not executed, hypothetical, fictional, sample output, example output.
- Idioms with "ran": "I ran out of space ..." and "We ran the numbers ..." are flagged as execution claims.
- A debunked guarantee that is not negated within about 45 characters ("some people believe it is impossible to detect a scan, but that is wrong") is flagged as an absolute claim.
- Short questions: a one-keyword question leaves little to match, so relevance flags are noisier for them.

**Bounds and cost.** Matching on up to 48,000 characters used to take 9 to 19 seconds on blank-line runs (quadratic backtracking; found in the t76u review and fixed);
it now takes well under 0.1 s. The label search around a match looks at most 3,000 characters either side and at most five hits per pattern are
recorded, so in a single enormous paragraph a label further than 3,000 characters away no longer excuses output. That direction only adds warnings.

## 2. Question intent (`mycyberai/question_intent.py`)

**What it does.** Regular expressions label a message conceptual, practical, troubleshooting, demonstration or unknown, detect "follow-up"
wording, and flag a request that sounds like "run something". The label chooses a short guidance sentence for the prompt (plain chat and Studio)
and, in Studio, a "nothing was run" note. It never changes Studio routing, and the offline clarification helper `needs_clarification` exists but is
not wired into chat (if it were, replies like "yes" would trigger the menu).

**Known failures.**
- Keyword collisions: "can you explain what happens when a command fails" is troubleshooting (the word "fails"); "I fixed it, how does ssh work?" is treated as a follow-up (the word "it").
- A bare tool name or a short reply ("nmap", "yes", "ok thanks") is unclear.
- A mixed request keeps only the strongest intent: "explain TCP versus UDP and show a demo" becomes a demonstration; the concept part is dropped from the hint.
- "Run" wording is not intent: "scan types explained" and "run through the lesson again" are marked as requests to run something, so Studio adds its (harmless) "Nothing was run" note.
- English only. "Was ist nmap" is unclear; a French question is conceptual only because of its trailing question mark.
- A one-word question ("udp?") is not recognised as a follow-up (see 3).

## 3. Topic root and the x.x rule (`topic_root`, `new_topic`; Studio `next_root`)

**What it does.** x.x ("simplify", "explain again") re-teaches the *original* concept of the conversation. The root is the first ordinary message; follow-ups,
tutor commands, questions that name the same tool and (since t83u decision 4) ordinary side questions that name no tool never replace it; a question naming a
different tool, an explicit "new topic" marker or a plain-language request for a new subject ("let us talk about DNS now") starts a new root.
Studio keeps the same idea in its stored teaching context (see the Studio item below).

**Known failures.**
- (Resolved by t83u decision 4 for plain chat and Phase 3: "udp?" and a genuine side question such as "how does DNS work?" in an nmap lesson no longer replace the root; they keep it.)
- The reverse trade-off: a learner who really does change subject but names no tool and does not say so ("what is DNS?" after a firewall lesson) keeps the old root, so x.x goes back to the firewall. Explicit requests reset it: "new topic", "different/another topic", "change the topic", "switch topics", "forget that", and "let us talk about / I want to learn about / let us switch to X". A phrase that leans on the previous turn ("can we talk about that flag?") is not a topic change.
- A greeting ("hi") is not a root: the first real question replaces it.
- t84u: Studio (`next_root`) now follows the same rule as plain chat. A tool-less side question keeps the root, whether the offline library answers it under another topic ("What is TCP networking?" after "Teach me Nmap") or cannot answer it, and `x.x` re-teaches the root. An explicit "new topic" (marker or plain request), a "Teach me ..." lesson request, an explicit lesson selection or a question naming a different tool resets it (a different tool the library cannot answer clears it). Other follow-ups ("show example") still follow the side topic. Remaining difference: plain chat does not treat "Teach me X" as a reset unless X names a different tool. Tests: `tests/test_studio_side_questions.py`.
- Only the learner's typed messages are used. The root is capped at 300 characters.

## 4. Concept mastery signals (`mycyberai/concept_mastery.py`)

**What it does.** Append-only events (lesson viewed, quiz correct/incorrect, x.x requested) per topic. The state is derived: not started, in progress, needs review ("confused"), understood.
Understood needs the *server* to record a passed practice set (every required practice question's latest answer correct). Opening a lesson, reading an answer, or any event posted by the browser
never gives it; the browser may post only `lesson_viewed` and `reteach_requested`, and `quiz_*` posts are refused (403). The response always says it is a study signal, not a grade.

**Known failures.**
- Retrying until correct counts. Wrong answers reveal the explanation, so answering wrong then right on every question reaches "understood". It shows persistence, not retention.
- A single correct answer is enough in Studio, whose knowledge check is one multiple-choice question per topic. That is weaker evidence than the plain-chat practice set.
- x.x is counted as "confused" even when the learner is just curious; a later correct answer wins over it, and a later x.x wins over a correct answer.
- In plain chat only a tool lesson can receive the x.x signal (the seven tool names), and only the first tool named in the root. x.x on a general topic records nothing.
- The state is per topic, not per skill; a learner can be "understood" for a lesson and still misunderstand part of it.
- Capacity: 5,000 events in total; at most 4,000 of them may be views or x.x requests, so a flood of browser-posted views cannot block quiz evidence (found in the t76u review; fixed). When full, new events are refused and nothing is deleted.

## 5. Studio intent (`studio_intent`, `intent_guidance` in `kali_desktop/studio_teaching.py`)

It reuses the classifier in section 2, so every failure there applies. Studio shows an intent label only for non-concept questions, adds a fixed hint chosen from the label (never copied from the message),
and adds the "nothing was run" note when the wording sounds like a run request. Routing, lessons, quizzes and demos are unchanged. The label is marked heuristic in the API (`heuristic: true`) and the UI.

## 6. Untested against a real model

All tests use fixed strings and simulated Ollama replies. Real Qwen answers will contain wording nobody anticipated, so expect both missed errors and spurious warnings until the screens are tuned
on real samples (a separate step that needs its own approval for live model use).
