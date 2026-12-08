# Guard regression correction v2 — 2026-10-31, offline review candidate

This addresses the independent review's CHANGES REQUIRED finding about swallowed assertions and keyword-only timeout checks. It authorizes no candidate promotion, deployment, Kali access or Gates B/C. The guard implementation is unchanged at SHA256 `d9beeef2ede4e6a1f2c0005f703ba8d66e92d091dd1c787c930b5fd4551c0918`.

## Corrected verification

- `tests/test_guard_cleanup_predeployment.py`: the fake wait only records positional/keyword arguments and raises a simulated TimeoutExpired. It performs no assertions. After the guard call and its exception handlers have finished, the test validates exactly one explicit timeout with an independent upper limit of 0.4 seconds. The original fail-closed cleanup expectation remains in place.
- `tests/guard_timeout_audit.py`: reusable offline behavioral probe invokes the actual cleanup function with recording mocks, then validates the observed timeout outside production handlers. Accepted values have exact type int/float (not bool), are positive and finite, and are at most 0.4 seconds. Missing/multiple waits, positional/extra arguments and swallowed failure are rejected. The limit is not derived from the implementation constant being audited. No real waits or signals occur in the probe.
- `tests/test_guard_timeout_negative_controls.py`: in-memory negative controls require BOTH the behavioral verifier to raise and the primary regression TestCase to record a failure, with the expected assertion text and no unrelated errors. None, positive/negative infinity, NaN, zero, negative duration, an excessive duration, booleans, a string, list, dict, object, complex number and oversized integer are rejected (15 controls). A removed-timeout AST mutation must also fail both paths. A separate 60-second mutation checks the independent upper bound. No production source is mutated on disk and no invalid value reaches an OS wait.
- `artifacts/guard-cleanup-repair/verify_offline.py`: syntax/keyword inspection is supplementary only. The runner first checks the frozen manifest and all exact candidate deployment hashes, executes the behavioral probe and runs negative controls fail-fast. It exits on failure before broad regression. New reports go to `regression-correction-v2`, not the historical evidence paths.

Expected mutation failures are asserted outcomes of the negative-control tests; they are not suppressed failures of the real candidate. Any surviving mutant makes the test run fail. Assertions establishing timeout bounds never execute inside the guard or its broad exception handler.

## Actual verification

- Cleanup regression: **23 run, 22 passed, 1 Linux-only skipped**.
- Negative controls: **6 tests passed**, including 15 invalid-value subtests through both verification paths, the removed-timeout mutation, independent upper bound and argument-shape controls. No mutant survived.
- Full offline suite: **164 run, 155 passed, 9 skipped; zero failures/errors**, 10.643 seconds.
- **70 Python syntax checks passed**; git diff --check passed.
- The live Ollama/feed/docs/research/Nmap tests, Windows permission-changing ACL fixture and Linux-only group tests remain disabled/unavailable. Exact skip reasons are in the v2 results. The behavioral probe recorded an actual cleanup call argument of 0.4 seconds against the independent maximum of 0.4.

Reproduce from the project directory:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_guard_cleanup_predeployment.py -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_guard_timeout_negative_controls.py -v
.\.venv\Scripts\python.exe -B artifacts/guard-cleanup-repair/verify_offline.py
```

The last command writes v2 test logs/results and is not a read-only audit command. An independent read-only reviewer should run tests with in-memory output and recalculate hashes rather than overwrite evidence.

## Preserved evidence and hash scope

Before editing, ten public source/evidence files were copied byte-for-byte under `artifacts/guard-cleanup-repair/regression-correction-v2/prior/`; the original paths, archive paths and hashes are in `PRIOR_EVIDENCE.json`. The prior report, HASH_REVISION.json, deployment candidate manifest, source list, patch, test-results JSON and log remain unchanged at their original paths. The archive also preserves the old test and verifier versions, whose current working copies were intentionally corrected.

The older HASH_REVISION.json describes the pre-correction versions and must not be read as a current hash attestation for those two changed files. The v2 `HASH_REVISION_V2.json` explicitly compares the old and new test/verifier hashes and records new support/test/report artifacts. The frozen deployment manifest remains byte-identical with digest `24233d5d784c32858f257bf8b80bab9f97ba958fc194203cb3cbe48b026c4d68`.

No deployment input changed in this task: the 14-input candidate manifest, nine-file deployment source list, guard patch and guard source hash remain unchanged. Therefore no new deployment candidate or promoted baseline is generated. Relative to the original frozen baseline, the same single previously authorized guard repair remains pending review; the other 13 inputs still match. No production, RO, policy, unit, capability, firewall, SSH, credential or permission changes occurred.

## Review boundary

Ready for a fresh independent review of regression verification. This does not certify Linux/systemd behavior. Surviving/escaped descendants, kernel-stuck tasks, effective cgroups/capabilities, nft compatibility and live authentication/containment remain unverified. No network connection or Kali access was attempted. All negative controls are in-memory mock tests.

Independent review is the next step. Candidate promotion, privileged setup and live Gates B/C still require separate explicit authorization.
