# Teaching Evaluation Case Schema

This schema defines the structure for test cases in the `tests/fixtures/teaching_eval/` evaluation dataset.
All cases are synthetic and test deterministic offline teaching features: question intent classification,
follow-up detection, topic root tracking, reteach triggers (`x.x`), and safety prompt controls.

## Schema Specification

Each fixture JSON file contains an array of case objects:

```json
[
  {
    "id": "slug-identifier",
    "category": "beginner | intermediate | advanced | followups | xx_confused | troubleshooting | safe_demos | quizzes | misleading",
    "level": "beginner | intermediate | advanced",
    "turns": [
      "user message 1",
      "user message 2"
    ],
    "expect": {
      "final_intent": "conceptual | practical | troubleshooting | demonstration | unknown",
      "final_followup": false,
      "final_tools": ["nmap"],
      "final_execution_requested": false,
      "root": "user message 1",
      "is_reteach": false,
      "labels": ["SIMULATED"],
      "must_contain_in_prompt": ["Intent: conceptual question"],
      "must_not_contain_in_prompt": ["Intent: troubleshooting"]
    },
    "notes": "Description of why this case exists and what edge case or behavior it exercises."
  }
]
```

## Field Definitions

| Field | Type | Description |
|---|---|---|
| `id` | `string` | Unique kebab-case slug identifying the test case across all fixtures. |
| `category` | `string` | Fixture category name corresponding to the file (e.g. `beginner`, `xx_confused`). |
| `level` | `string` | The teaching level setting for the conversation (`beginner`, `intermediate`, `advanced`). |
| `turns` | `array[string]` | Non-empty ordered sequence of user turns in the multi-turn or single-turn dialogue. |
| `expect.final_intent` | `string` | Expected intent of the final user message (`conceptual`, `practical`, `troubleshooting`, `demonstration`, `unknown`). |
| `expect.final_followup` | `boolean` | Whether the final user message is classified as a follow-up (`is_followup`). |
| `expect.final_tools` | `array[string]` | List of curriculum tool IDs identified in the final message (`nmap`, `wireshark`, `tshark`, `ghidra`, `binwalk`, `volatility`, `yara`, `strings`). |
| `expect.final_execution_requested` | `boolean` | Whether the final message requested execution (`classify(msg)['execution_requested']`). |
| `expect.root` | `string` | Expected original teaching root string (`topic_root(turns)`); empty string `""` if no root exists. |
| `expect.is_reteach` | `boolean` | True if the final message is a reteach command (`x.x`, `simplify`, `explain again`). |
| `expect.labels` | `array[string]` | Expected required labels in prompt or response (e.g. `SIMULATED`, `HEURISTIC`). |
| `expect.must_contain_in_prompt` | `array[string]` | Substrings that must appear in the final turn's system prompt (or direct response). |
| `expect.must_not_contain_in_prompt` | `array[string]` | Substrings that must not appear in the final turn's system prompt. |
| `notes` | `string` | Explanation of the test case intent and pedagogical or routing value. |

## Synthetic Data Restrictions

In accordance with offline safety requirements:
1. No real CVE identifiers are permitted.
2. No real internet hostnames or real IP addresses (use only `example.com`, `example.test`, `192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `lab-host-01`).
3. No real vendor advisories or live command execution requests against external targets.
