# Transport-injection repair update - 2026-10-31

Current status: READY FOR FRESH INDEPENDENT OFFLINE REVIEW OF DISABLEMENT ONLY. No live-use approval. This update supersedes the earlier incomplete production-disablement claim below; prior exact report/source/hash records are archived under artifacts/gate-a-access/collector-injection-repair/prior/.

Root cause: exchange(c, spawn=None) gated on the optional argument, not a production security decision. A caller could supply a real transport callable, skip validate and reach SSH. Current production exchange(c=None) has no spawn parameter and unconditionally returns BLOCKED without inspecting c. Supplying spawn/extra arguments raises TypeError without invoking them. Its body has no transport callable, filesystem, network or credential operations.

The previous transport implementation, including independent monotonic deadline and monotonic reader/child cleanup tracking, moved to tests/collector_transport_harness.py. Its exchange AST matches the previous candidate exactly. It has no config/validate/main CLI and no real default transport. Production imports neither the harness nor tests, asyncio, subprocess or socket. There is no dynamic import/dispatch link from production into it. Explicitly importing test code or editing/monkeypatching Python can execute arbitrary Python and is outside this production-entry-point guarantee; the harness is not an approved executor.

Affected entry points:
- Direct import: defines constants/pure helpers; no transport executes or harness imports.
- exchange() or exchange(config/callable positional value): always BLOCKED, no argument inspection.
- exchange(..., spawn=...) or other unsupported argument shapes: TypeError, no callable invoked.
- validate(...): unconditional credential_binding_unavailable, before file metadata/read.
- main()/script or Python -m execution: same main guard; BLOCKED/nonzero, no config/credential lookup. Production contains no PASS_DIAGNOSTICS_ONLY result or real transport logic.
- Public byte parsing and argument-building helpers do not launch/read credentials; they are not live authorization or binding providers.

Regression evidence: 26 targeted passed. Full offline 219 run, 208 passed, 11 skipped, zero failures/errors. Source/CLI/import tests intercept file-open, subprocess and socket operations and verify no calls; config mocks/callables remain untouched. Structural checks supplement behavior: no production transport/harness imports or PASS path, exchange signature only c. Simulated Windows ordinary-user CLI and sandbox refusal both tested. Script-style __main__ execution/import tested in memory with module state restored; no child executed. Prior injected exchange compiled in memory fails the no-injection oracle with one expected assertion failure, zero errors; only mock spawn used. Existing original late-spawn/reader-cleanup unsafe controls still fail their regressions in the isolated harness. No assertion establishing security is hidden inside a production callback.

Three changed/new Python sources parse and git diff --check passed. Existing guard/supervisor review hashes, all 14 current deployment candidate inputs and frozen manifest remain unchanged. Previous collector and collector-repair evidence remain unchanged in their artifact directories; old source/report hashes intentionally describe archived versions. New PRIOR_EVIDENCE.json and HASH_REVISION.json plus logs/patch describe this revision without overwriting baseline or candidate manifests.

Changed files: scripts/collect_gate_a_readonly.py; tests/test_gate_a_collector.py; new tests/collector_transport_harness.py; COLLECTOR_SECURITY_REPAIR.md; GATE_A_OPERATOR_COLLECTOR.md; GATE_A_STATUS.md; new artifacts/gate-a-access/collector-injection-repair/ review bundle. No MyCyberAI app, production, RO helper, credentials or Kali configuration changes.

Windows credential/known-host binding, owner/DACL/reparse protection, OpenSSH handle-sharing compatibility and noncooperative process/startup lifecycle remain UNRESOLVED. Mocks verify refusal and harness behavior, not those native properties. No launch instructions apply. Fresh independent review is required; no PASS or deployment/promotion/Gates B/C authorization is claimed. Work stops at this offline disabled candidate.

---

# Prior repair report (historical)

# Collector security repair: fail-closed partial candidate - 2026-10-31

Verdict: STOP FOR LIVE USE. Ready for fresh independent review of the disabled partial repair ONLY; not all three findings are resolved for a usable collector. No native Windows binding provider is implemented/verified, so the live Windows CLI and default transport are hard-blocked. No live launch instructions apply. No independent PASS is claimed.

## Three findings

1. HIGH file replacement: old validate checked mutable names and closed the public known_hosts read before passing paths to SSH; no stable binding/ownership/DACL proof. Python stat, read-only attributes and symlink checks do not establish replacement protection. Current validate always raises credential_binding_unavailable before ANY credential/path operation; main reaches that interlock before config and has no enable flag/fallback. Default exchange has no real subprocess default. This prevents exposure while preserving all original credentials/configuration, but is NOT an implementation of safe Windows credential consumption. The old pure fingerprint parser is retained as validate_host_bytes for public byte fixtures only; it does not authorize path use. The old host mismatch regression now targets that pure parser, while new tests require the live validation gate before access. No private key was read or copied.
2. MEDIUM late creation: monotonic deadline captured independently; checked immediately after spawn returns, after normal result acquisition and before PASS after cleanup. A spawn swallowing cancellation and returning late receives cleanup before any diagnostics write and reports timeout. These changes prevent the reproduced false PASS; they do not turn cancellation into forcible interruption of synchronous Windows process creation or an indefinitely noncooperative coroutine.
3. MEDIUM misleading cleanup: separate readers_clean and child_reaped fields; overall cleanup_confirmed requires both and remains false after cleanup_unconfirmed. A reader cleanup error cannot be overwritten by successful direct child reaping. Result remains FAIL; no diagnostics success data is published on failure.

## Before/after regression evidence

BEFORE_REGRESSIONS.log: three new finding regressions run against the original candidate BEFORE correction, three expected failures, zero errors. Targeted final: 21 tests passed. Full offline: 214 run, 203 passed, 11 skipped, zero failures/errors. TEST_RESULTS.json and logs contain exact skips. Live integrations/SSH/Nmap, actual Linux groups, real-child fixtures and ACL-changing fixture were excluded. Existing guard/process regressions still pass. Both modified Python sources parse; git diff --check passed.

Negative controls compile the archived original validate/exchange functions in memory and run each new finding regression: all three produce an expected test failure with no unrelated error. Assertions run outside production handlers. Gate tests cover simulated private/known-hosts replacement, symlinks/junctions/unknown reparse, unsafe DACL/owner and UNC uncertainty by requiring no path inspection or launch at all. These prove the refusal policy, NOT native replacement prevention. Existing mocks still exercise public pin mismatch, malformed/duplicate/extra JSON, unexpected operation, output bounds, kill/reap failures, default sandbox refusal and sanitized failure reports.

## Windows API review and unresolved blocker

Microsoft CreateFileW documents share modes lasting until handle close, FILE_SHARE_DELETE controlling delete/rename sharing, FILE_SHARE_WRITE controlling write sharing, and FILE_FLAG_OPEN_REPARSE_POINT. GetSecurityInfo retrieves owner/DACL from a handle with READ_CONTROL and explicitly does not solve concurrent security-descriptor changes by itself. References:
- https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
- https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo

Required future native design: open existing local files with minimal rights, verify all reparse/ancestor behavior, ownership and effective DACL from stable handles; pin parents/files against replacement/write while SSH consumes the same objects; read public host bytes from the pinned object; inspect private identity metadata only; prove Windows OpenSSH can read under the chosen sharing policy without exposing keys. Reject sharing conflicts, unknown ACE/reparse types, remote/UNC paths and unsafe permissions. Protect lifecycle including timeout/unknown child state. Do not copy private keys or create an allegedly immutable staging directory without separately reviewed permissions, owner and handle lifecycle. No such provider, staging copies, credentials, native handle tests or ACL changes were created/run here.

These properties cannot be established from the existing code or mocks alone. Per authorization, the fallback is hard refusal, not weaker protection. Any future native implementation and disposable runtime fixture must be separately reviewed before live use; original credential files must remain unchanged. No privileged access is requested to bypass this blocker.

## Remaining process limitations and stop boundary

All reachable actual launch paths are disabled. The injected exchange remains a mock harness: asyncio timeout is cooperative; inherited await/gather and asyncio.run shutdown behavior do not supply a hard bound for arbitrary cancellation-resistant tasks or synchronous Windows kernel stalls. No new unbounded wait was added, but a strict live lifecycle bound has NOT been established. This is another reason not to enable the transport. Actual Windows handle/process/pipe/orphan behavior, DACL semantics, credential-file sharing and remote diagnostics remain UNVERIFIED. No live child, SSH, Kali, credentials, privilege, production, firewall/PAM/systemd or sandbox change occurred.

## Integrity and review package

Original collector code/tests/report and its REVIEW_SHA256.json, TEST_RESULTS.json and regression.log were archived byte-for-byte before edits. Original review/results/manifest files remain unchanged in their original artifact directory. That old review's code/test/report hashes intentionally describe the archived versions, not the repaired working copies. HASH_REVISION.json records explicit before/after comparisons and new artifact hashes; no frozen baseline, guard/process candidate manifest, reviewed guard/runner source or original production file was rewritten. No candidate promotion.

Changed working files: scripts/collect_gate_a_readonly.py, tests/test_gate_a_collector.py, GATE_A_OPERATOR_COLLECTOR.md, GATE_A_STATUS.md. New COLLECTOR_SECURITY_REPAIR.md and artifacts/gate-a-access/operator-collector-repair/ bundle. This report does not erase the previous review's findings or imply the missing native provider exists.

Next step: fresh read-only independent review of the interlock, deadline/cleanup corrections, failure/negative controls and preserved hashes. Review may approve only offline partial behavior; no live collector launch, provisioning, promotion or Gates B/C follows. Work stops at the unresolved Windows protection/lifecycle properties.
