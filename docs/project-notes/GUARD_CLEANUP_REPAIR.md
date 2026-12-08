# Offline guard cleanup repair — candidate for independent review only

Authorization: offline-only correction of the unbounded wait in `lab_runner/containment_service.py`. No deployment, credential access, privileges, Kali access, Nmap, services, firewall or production changes were performed. Gates B/C remain unapproved. This candidate is not installed and has not received independent approval.

## Corrected behavior

The old failure path killed a stalled nft child and then called `process.wait()` with no timeout. The candidate retains Linux child ownership with `waitid(WEXITED | WNOHANG | WNOWAIT)` until process-group signaling is complete. It rejects unexpected SIGCHLD handlers and reinstalls the default disposition in the verifier process to clear inherited auto-reaping flags. No sshd, systemd or global signal configuration is changed.

Collection has a two-second deadline and the existing 64 KiB combined output limit. Even after both pipes close, a still-running child must exit before data collection can complete. No poll/reap occurs before group signals, preventing a reaped leader's reused PID from receiving destructive signals.

Cleanup sends TERM to the owned group, allows 0.1 seconds, then sends KILL to the same still-pinned group, including when its leader has already exited. The only Popen.wait call uses a 0.4-second timeout. Group absence is checked for at most another 0.2 seconds. Destructive signals stop before the leader is reaped; after reaping, only signal 0 is used for absence inspection. A reused PID could conservatively cause rejection, not destructive signaling of a new group.

The configured cleanup wait budget is 0.7 seconds, excluding ordinary syscall/scheduling overhead. This is a bound on software waits, not a promise that an uninterruptible kernel task can be killed. Failed termination, failed/timed-out reaping, lost child ownership, remaining group, denied group inspection or pipe-close failure raises `CleanupUnconfirmed`. Both pipe closes are attempted. Cleanup failure overrides valid JSON/exit status and the existing socket handler returns `ok: false`; no containment attestation is published. There is no unlimited retry or fallback wait.

## Security/resource review

- Fixed `/usr/sbin/nft -j -nn list table inet mycyberai_lab_acceptance`, shell=False, sanitized environment and start_new_session remain unchanged. No request-controlled PID, argv, file path, signal or deadline is introduced.
- Ownership is checked with the child-specific non-reaping wait API before signaling. A lost/already-reaped child causes refusal before any group signal. The verifier is single-request and single-threaded with no other child waiters. Root, the interpreter and the fixed executable remain trusted.
- No capability or identity change: the proposed unit remains root with only CAP_NET_ADMIN in its bounding/ambient sets; no CAP_KILL, sudoers or execution-account privilege is added. Same-UID child signaling is used; a denied signal fails closed.
- No unit, policy, containment-rule, socket permission, protocol, signing or kill-switch change. The unit's 5-second RuntimeMaxSec, 1-second TimeoutStopSec, 64 MiB MemoryMax and eight-task limit remain unchanged; live effectiveness is unverified. Systemd's existing cgroup cleanup remains an independent outer defense, not evidence of successful internal cleanup.
- Escaped descendants/hostile root or modified trusted binaries are outside the process-group guarantee. Any group that cannot be verified absent blocks success; effective kernel/cgroup behavior still needs approved Linux validation. No timeout or security assertion was weakened.

## Verification

- Targeted: **23 tests, 22 passed, 1 skipped**. The original finite-timeout assertion is retained. New coverage includes normal exit, closed-pipe stalls, ignored-TERM escalation, signal failures, timed-out/failed reaping, remaining/uninspectable groups, lost identity, pipe-close failure, output limit, invalid JSON/nonzero exits, SIGCHLD constraints and negative socket replies.
- A real ordinary-user sleeping Python child confirms bounded direct-child kill/reap on Windows. Linux observation/group signaling is mocked in that Windows fixture; it is not Linux acceptance.
- Full offline: **158 tests, 149 passed, 9 skipped**, no failures/errors. **68 Python syntax checks passed.** Live Ollama/feed/docs/research/Nmap tests are disabled; Linux-only group tests are unavailable; the Windows ACL fixture is deliberately skipped because permission changes are excluded.
- Static review confirms every guard Popen.wait call has an explicit timeout. git diff --check passed. Only the authorized verifier differs among the 14 frozen deployment inputs; the other 13 match exactly.

Reproduce from the project directory, without PowerShell script execution or policy changes:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_guard_cleanup_predeployment.py -v
.\.venv\Scripts\python.exe -B artifacts/guard-cleanup-repair/verify_offline.py
```

The offline runner sets live flags only in its own process and uses isolated test fixtures. See [test results](artifacts/guard-cleanup-repair/TEST_RESULTS.json) and [log](artifacts/guard-cleanup-repair/regression.log).

## Explicit proposed hash revision

File: `lab_runner/containment_service.py`

| Version | SHA256 of exact source bytes |
|---|---|
| Frozen reviewed baseline | `e7c7f5f20c57a66af251ae4178dc7feb62c540ce63c686c68e058ebeb5a4a9b9` |
| Repaired unapproved candidate | `d9beeef2ede4e6a1f2c0005f703ba8d66e92d091dd1c787c930b5fd4551c0918` |

The original `artifacts/predeployment-check/deployment-manifest.json` and earlier source-hash lists remain untouched. New, explicitly unapproved files are in `artifacts/guard-cleanup-repair/`: `candidate-deployment-manifest.json`, `HASH_REVISION.json`, `SOURCE_SHA256SUMS`, `guard.patch`, `verify_offline.py`, `TEST_RESULTS.json`, and `regression.log`. No baseline is silently promoted or regenerated. The candidate manifest describes all 14 inputs and identifies the single authorized difference; the new source list covers the nine runner/unit deployment files.

Earlier Gate A evidence/hash-match statements are historical checkpoints preceding this authorized repair. Old installation manifests/bundles must not be treated as approval for the candidate. If checkout, line-ending conversion or formatting changes bytes, rehash and review again; Git currently warns about possible LF-to-CRLF conversion. Do not relax a mismatch or deploy whichever bundle happens to be present.

## Status and remaining boundary

**Ready for independent review of this offline repair. Not ready for deployment/live acceptance.** Actual Kali peer authentication, effective capabilities/cgroups, nft compatibility, Linux process-group behavior, reaping under kernel stress and reboot containment remain unverified. Current executor access restrictions have not been changed or retried. Production and RO behavior are not freshly live-tested by this offline task.

The next action is independent review of the candidate diff/hash revision. Any adoption of a new frozen baseline, privileged setup or Gates B/C requires separate explicit approval; this repair grants none of those permissions.
