# Simulated Kali curriculum

This track teaches the seven tools already in the read-only Linux catalog. It is a study aid. It does not run Kali, open SSH, scan a network, or start Q1.

The canonical data is `mycyberai/kali_curriculum.py`. The explorer panel reads it from `/api/kali/curriculum`. If this note and the module disagree, the module and its tests win.

## Roadmap

The order moves from static reading toward a network example. Each item is still simulated.

| Order | Catalog id | Risk placeholder | What the learner practices |
| --- | --- | --- | --- |
| 1 | `strings` | `static_read` | Readable text is a clue, not proof of behavior |
| 2 | `yara` | `static_read` | A rule match is not a malware verdict |
| 3 | `binwalk` | `static_read` | A signature hit is not a confirmed embedded file |
| 4 | `ghidra` | `interface_walkthrough` | A decompiler line is a hypothesis |
| 5 | `volatility` | `saved_artifact` | A memory example is a snapshot, not a live change |
| 6 | `wireshark` | `saved_artifact` | Read two fictional packets from a named capture |
| 7 | `nmap` | `simulated_network_example` | An open port in fiction is not permission to scan |

Risk classes are labels for teaching. They are not scores, not a live risk assessment, and not authorization.

`nmap` uses `192.0.2.10`, a documentation address from TEST-NET-1. `wireshark` uses `192.0.2.10` and `192.0.2.20` the same way. No packet is sent.

## What a learner sees

Each card has:

- an objective and prerequisites
- a fixed command preview, or a screen description for Ghidra, with each part explained
- invented output, one explanation per line, labeled `SIMULATED OUTPUT - not executed`
- five steps: preview, explain the parts, walk the output, answer in your own words, stop
- the same practice question as the existing catalog lesson

The stop step says no process was started. A future live lab would still need its own human emergency stop.

The same card shows the teaching explanations for that tool. Beginner, intermediate, and advanced text come from `GET /api/kali/curriculum/{tool_id}/explanation`. The beginner level says what the tool is for and what each part of the fixed example means. The intermediate level reads the simulated output and gives a better answer to the practice prompt. The advanced level covers limits and why the example is still not permission. The card also shows the reading order, the common mistakes, the notices, and fourteen teaching points. Each teaching point is study text for the fixed example, followed by a still-missing line. The still-missing line is the gap. It is not a claim that the point is finished. Switching levels changes only the level text. It does not run a tool, record an open, or mark a walkthrough. Continue from the study overview opens the recommended card, and that card includes these explanations and the fourteen points. Fetching an explanation by itself does not record an open. Opening a catalog lesson still does not record an open.

The open card also shows its place in the track, such as lesson 4 of 7. That position is the lesson order only. It is not a grade, a score, or mastery. Previous lesson and Next lesson call the same open path as the list, so the destination card loads its teaching explanations and records an opened visit. GNU strings is first and has no previous control. Nmap is last and has no next control. The card already carries `previous_id`, `next_id`, and `track_count` for that move. Nothing on the card adds a visit kind, a command field, or an execution audit.

## Study notes

`POST /api/learning/notes` stores a local note for one catalog section or one curriculum step. Notes are not graded and do not certify mastery. Saving a note does not mark the simulated walkthrough as reviewed. The table keeps at most 200 notes. When it is full the request is refused and nothing is deleted.

Saving a note that mentions a command stores that text. It does not run the command.

The Kali Tools Explorer shows the notes for the open simulated lesson. The catalog lesson shows the notes saved on the current catalog step. Both places say the text is study history.

## Reading log

Opening a simulated lesson records that the learner opened it. `POST /api/learning/visits` accepts only `source: kali_curriculum` and `kind: opened` or `kind: reviewed`. A reviewed mark means the learner says they finished reading the simulated steps. It is not a grade, a score, or proof of skill.

The same screen lists each lesson as not opened, opened, or walkthrough marked, and a newest-first history with Revisit. Revisit opens the same simulated card again and counts another open. The catalog lesson shows that status and can jump to the simulated card. Opening the catalog lesson by itself does not count as opening the simulated lesson.

The activity table keeps at most 200 opens and marks. When it is full, the current status still updates and the new event is not appended. Nothing is deleted. Notes stay on their own 200-row cap.

`GET /api/learning/progress` and `GET /api/learning/history` return the reading log beside the note counts. `mastery` stays false.

## Study overview

`GET /api/learning/overview` summarizes the seven-lesson reading log. The same object is included on `GET /api/learning/progress` as `overview`. Reading the overview does not open a lesson. Opening a catalog lesson does not open the simulated card. Saving a note does not mark a walkthrough.

The overview counts lessons by current status: not opened, opened, or walkthrough marked. Those three counts add up to seven. It also returns the total note count and, for each lesson, the title, the study status, and the note count as separate fields. The screen lists those three on their own, so a title such as Volatility 3 is not run together with a count of 0. `graded` and `mastery` stay false. There is no score. The text says this is study history, not a grade, not mastery, and not permission.

`progress.opened_count` still means lessons that have been opened at least once, including lessons whose walkthrough is already marked. `overview.status_counts.opened` means the current status is opened and the walkthrough is not marked. The screen shows the three status counts so those two meanings are not presented as the same number.

The next lesson follows the curriculum order: GNU strings, YARA, Binwalk, Ghidra, Volatility 3, Wireshark / TShark, then Nmap. The recommendation is the first lesson that has not been opened. If every lesson has been opened, it is the first lesson whose walkthrough is not marked. One control, Continue with that lesson, opens that simulated card and records the open. If every walkthrough is marked, the overview says the track walkthroughs are marked and the learner can revisit any card. There is no continue control in that case, and there is no control that removes a mark.

The Linux tools catalog shows the same overview. Continue with the recommended lesson switches to that simulated card. Opening the catalog page, the overview, or a catalog lesson does not record that open. Showing the simulated cards after every walkthrough is marked does not record an open either.

## Design notes for controls that are not active

These are requirements for any later runner. This slice does not implement them.

- **Approvals.** A lesson is not approval. A future simulated runner would need a fresh human confirmation for one fixed template, bound to a digest, and would reject custom arguments or targets.
- **Audit logs.** Study notes, opens, and walkthrough marks are learning history only. An execution audit would be append-only and would record proposal, approval, the SIMULATED or LIVE label, and stop. It would not store credentials or live output. Nothing here writes an execution audit.
- **Timeouts.** Responses are prewritten. A future task would need a short wall-clock timeout, an output cap, and a `TIMED_OUT` status. This API does not accept a timeout or a command string.
- **Emergency stop.** There is no running task to cancel. A future lab control must cancel proposed and running work and refuse new work until a person releases the stop. This track does not call or replace the laboratory stop, and it does not touch Q1.
- **Output explanation.** Every simulated line has a paired explanation and a SIMULATED label. A named service, port, or file is a teaching clue, not evidence about the learner's computer.

Q1 remains BLOCKED. Catalog hooks do not mark a tool installed and do not enable the knowledge SSH inventory.
