# Kali tool explanations

This note describes a text-only teaching layer for the seven tools already on the simulated Kali track. The canonical prose is `mycyberai/curriculum_explanations.py`. If this note and that module disagree, the module and `tests/test_curriculum_explanations.py` win.

The fixed examples themselves still live in `mycyberai/kali_curriculum.py`. This slice does not replace that module and does not invent a second command or a second target.

## What this slice is

A learner can read each catalog tool three times, against the same simulated example:

| Level | What it teaches |
| --- | --- |
| Beginner | What the tool is for, what each part of the fixed example means in plain language, and what not to conclude |
| Intermediate | How to read the simulated output, which words are an observation in the fiction and which are a guess, and a better answer to the existing practice question |
| Advanced | Limits of the technique, defensive or investigative context, and why the example is still not permission to run the tool against a real system |

The track order is unchanged: `strings`, `yara`, `binwalk`, `ghidra`, `volatility`, `wireshark`, `nmap`. There is no eighth tool and no new simulated module.

Each payload is built from the current curriculum card. The command preview, the example parts, the simulated lines, the common mistakes, and the practice question are copied from that card. The teaching module also pins those strings. If the curriculum example changes, the payload fails closed instead of explaining a different command.

The same payload has `study_points`, fourteen objects in the mission order from `MASTER_ROADMAP.md`. Each object has `id`, `title`, `text`, and `still_missing`. The text is study prose for the fixed example. The fixed example is appended from the curriculum card. A point body that already contains that example, or another tool's example, fails closed at import. `still_missing` is the gap that prose does not close. The gaps are `STUDY_GAPS` in `mycyberai/curriculum_explanations.py`, and `KALI_TOOL_COVERAGE.md` repeats them. The practice prompt stays the curriculum question. An ungraded follow-up sits on `practice.follow_up` and inside the exercises point. There is no score.

The card shows the fourteen points under Teaching points, including each still-missing line. Switching beginner, intermediate, and advanced still changes only the level text.

Network examples stay on TEST-NET-1 `192.0.2.0/24`. `nmap` keeps `192.0.2.10`. `wireshark` keeps `192.0.2.10` and `192.0.2.20`. No packet is sent. File names stay fictional: `sample.bin`, `lab-rules.yar`, `firmware-lab.bin`, `lab-memory.raw`, and `lab.pcap`. The Ghidra card stays a screen description, not a shell command.

Every payload includes `status: TEACHING_TEXT_ONLY`, `execution_enabled: false`, `native_execution: false`, `simulation: true`, `q1: BLOCKED`, `graded: false`, and `mastery: false`. There is no score.

Callers import the helpers directly:

- `explanation(tool_id)` for one of the seven ids
- `index_payload()` for the list
- `all_explanations()` for the seven payloads in track order

Any other argument, including a command string or a target, returns `None`.

`GET /api/kali/curriculum/{tool_id}/explanation` returns that same payload for one catalog id. The path id must be one of the seven ids. A command string, a target, an unknown id, or any query parameter is refused. The route does not record an open, mark a walkthrough, grant permission, or write an execution audit.

## What this slice is not

- It is not a runner, a shell, an SSH client, a scanner, or a packet path.
- It does not read a host file, approve a digest, write an execution audit, arm a timeout, or call an emergency stop.
- It does not accept a learner-supplied command or target.
- It is not a grade, a mastery claim, or a score. A walkthrough mark, a study note, or an approval record is not permission to execute.
- It does not claim the tool ran, and it does not make Q1 available. Q1 remains BLOCKED.
- It does not contact `192.0.2.0/24` or any other address.
- The simulated lesson card shows the three levels with the fixed example, the simulated lines, the practice prompt, the common mistakes, the reading order, and the notices. Switching levels does not send a request and does not run a tool. Continue from the study overview opens the recommended card with that text. Opening a catalog lesson still does not record an open. Ghidra stays a screen description.

`Native()` is unchanged. Off Windows it still raises `PermissionError` with the message `Windows Q1 unavailable`.
