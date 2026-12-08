# MyCyberAI v0.4 Phase 1 — laboratory architecture and threat model

## Status and boundary

This is an implemented, disabled-by-default execution foundation. The separate runner can execute the fixed Nmap profiles when manually installed under a new unprivileged identity and supplied a matching root-owned target policy. It has **not** been deployed to Kali or used to scan the phone, home network, VM, or any external address during implementation. The existing `mycyberai_ro` helper, permissions, keys, trusted hosts, launch configuration and production process were not changed or restarted.

The Laboratory UI is reviewed with a separate database/server. A still-running v0.3 backend hides the new tab and reports its real version; deploying the new backend on port 8000 requires the user's restart approval. No account creation, privileged capability, network/firewall/SSH configuration change, dependency installation or new credential generation has been performed.

## Data flow

```mermaid
flowchart LR
  AI[Teacher / Research model] -->|typed proposal only| P[Pending proposal]
  O[Trusted local operator] --> R[Target registry approval]
  O -->|approve exact plan hash| A[15-minute one-use approval]
  R --> P --> A
  A -->|explicit execute| B[Laboratory broker]
  B -->|independent SSH identity + signed envelope| X[Forced-command Linux runner]
  X --> G[Root-owned target policy and replay ledger]
  G --> N[Fixed unprivileged Nmap argv]
  N --> E[Bounded raw output and exit evidence]
  E --> D[SQLite audit chain and structured summary]
  D --> T[Teacher evidence draft]
```

No arrow runs from model output to the execution endpoint. One fenced `lab-request` JSON object may become a pending proposal after normal streamed chat completes; malformed, unsupported, unknown-target, expired or over-scope proposals are rejected. This parsing does not execute code. The model receives only active target IDs, permitted types and port scope when a lab experiment is requested. There is no model HTTP callback, registry writer, approval method, raw shell parameter or ability to install tools.

## Components

- `mycyberai/laboratory/models.py`: strict API objects, unknown-field rejection, narrow IPv4 scope and integer argument validation.
- `repository.py`: additive `lab_targets`, `lab_runs`, `lab_events`, `lab_anchor` tables. Existing chat/research/knowledge tables are retained.
- `policy.py`: immutable actor grants. Operator: registry/propose/approve/execute/cancel; model: propose only; source: none. Global stop blocks all new operations except cancellation.
- `service.py`: one application experiment at a time, exact approval, deadline, evidence/provenance validation, cancellation and reconciliation. Restarted runs become interrupted/unconfirmed and are **never** replayed automatically.
- `transport.py`: separate SSH identity, trust file and approval secret; one fixed `mycyberai-lab-v1` remote protocol. Read-only SSH code is not reused or modified.
- `lab_runner/protocol.py`: dependency-free validation/compiler shared with the manually provisioned runner.
- `lab_runner/agent.py`: Linux-only non-root forced-command service, independent scope/HMAC validation, replay prevention, account-wide execution lock and cancellation markers.
- `lab_runner/process.py`: trusted executable invocation with argv, no shell, process groups, wall deadline, Linux resource limits and `no_new_privs`.
- `evidence.py`: bounded XML parsing and one-target/approved-port checks; entity declarations rejected. The ordinary Nmap `DOCTYPE nmaprun` is tolerated without processing external entities.
- `packets.py`: non-executable capture plans and bounded offline classic-PCAP protocol counts.
- `static/laboratory.js`: target/proposal/approval controls, polling live audit events, evidence labels, Teacher handoff and emergency stop.

## Target and approval rules

No target is registered or implicitly authorized, including Kali, the phone, gateways, or sample addresses in documentation. A target must include one IPv4 literal, a /24-or-narrower RFC1918/loopback network, an ownership/authorization declaration, permitted experiment kinds and explicit TCP port numbers. Hostnames, ranges, broadcast/network targets, public/link-local/multicast scope and IPv6 are rejected. Expiration is at most 24 hours; shorter grants are recommended.

Registration produces pending status. Explicit target authorization is separate from experiment approval. Each proposal freezes the complete target grant (including revision), experiment and compiled command. Approval confirms the exact SHA256 plan hash and expires in at most 15 minutes or at target expiry. Execution consumes that approval atomically once. Changing/revoking a grant invalidates old plans. Scope is checked again before dispatch and while processing evidence; the runner independently compares the complete target grant with its administrator-installed policy. The application cannot write that policy.

Both discovery and port experiments create network traffic and require explicit operator approval; “host discovery” is not treated as passive. The operator is responsible for truthful ownership and containment declarations. A checkbox is not technical proof of ownership or topology. Actual runner enablement requires the independent policy and manual containment acceptance described in LAB_SETUP.md.

## Nmap profiles

Only `/usr/bin/nmap`, root-owned, not setuid/setgid, not group/world writable and without file capabilities, may run. The runner recomputes the argv and rejects mismatches. The target is one numeric IPv4 address. Ports are explicit integers (1-16; at most four for host discovery) and must be a subset of the approved grant.

- Host discovery: unprivileged `-sn -PS<approved ports>` connect probes.
- TCP discovery: unprivileged `-sT -Pn -p <approved ports>`. `-Pn` avoids extra default discovery probes outside the selected ports; it is not an authorization bypass.
- Common fixed controls: `-n`, `--disable-arp-ping`, one parallel probe, 200 ms scan delay, one retry, fixed XML stdout output and bounded host timeout.

No raw SYN/UDP scans, OS detection, service/version detection, NSE, scripts, evasion/decoys, spoofing, user-selected executable, arbitrary flags, input files, proxy options or exploit execution exist in the protocol. Kernel TCP retransmissions/ordinary neighbor resolution can still generate traffic; application flags are not a replacement for verified network isolation or future egress enforcement.

References: [Nmap host discovery](https://nmap.org/book/man-host-discovery.html), [options](https://nmap.org/book/man-briefoptions.html). These document tool semantics, not proof this runner has passed live Kali acceptance.

## Runner limits and cancellation

Each tool has a maximum 60-second wall deadline, shortened by target/approval expiry. The Linux supervisor uses a new process session and kills the complete process group (TERM, short grace, KILL). CPU limits are at most 15/16 seconds, address space 1 GiB, regular-file output 2 MiB, 64 file descriptors and 32 per-UID processes. `no_new_privs` prevents executable privilege elevation. Combined stdout/stderr is capped at 1 MiB and forwarded as bounded events; the SSH transport has additional line/total/error-output limits. Nmap's output profile writes to stdout, not a user-supplied path.

The remote ledger rejects reused run IDs. Cancellation creates a durable marker before dispatch or signals the supervisor through its polling callback; a cancelled ID cannot later start. A runner-wide file lock prevents concurrent execution by multiple application instances. EOF/broken output, HUP/TERM and normal exception cleanup terminate the managed process group. The fixed Nmap profile does not launch scripts. This is not a cgroup/container supervisor for arbitrary hostile binaries or escaped process groups; those are outside the allowed tool set.

The global emergency stop cancels lab tasks/unused approvals, research work and read-only SSH through a combined callback. Releasing it does not resurrect cancelled experiments or reconnect read-only SSH. If transport is lost, the broker sends a separately authenticated cancellation. It reports **unconfirmed** when it cannot obtain acknowledgement, blocks new execution, and allows explicit retry/reconciliation. It never claims a remote stop merely because a local SSH process closed. The runner's own deadline still bounds a disconnected operation. Recovered interrupted runs require operator reconciliation; no automatic retry can duplicate network effects.

## Evidence, teaching and audit

The UI distinguishes not-executed proposals, dispatch awaiting evidence, actual runner process starts, test fixtures and uploaded captures. Completed execution requires a matching started-command event, terminal successful exit, valid bounded Nmap XML and in-scope host/ports. Failed, partial, interrupted or over-scope evidence is not promoted into successful findings. `open` is a connect observation, not proof of a particular service/version; a missing response does not prove host absence.

Commands, output chunks, exit codes, timestamps, errors, approvals and lifecycle events are recorded. Tool output is untrusted text and rendered through safe DOM text. Teacher Mode receives a prepared evidence draft, not an execution instruction, and must explain observation limits. AI summaries are not verification. Test-fixture results remain labeled fixtures even when a real OS child produced fixture bytes.

Audit rows form a SHA256 chain and are checked against a stored tail anchor before new privileged lab actions. Payload edits, removal and truncation are detectable while the anchor remains trusted. This is **tamper-evident**, not an immutable audit service: a machine administrator or attacker who can rewrite the database and anchor can forge both. Export the head and a database backup to independently protected storage for stronger assurance. HMAC signatures/secret material and SSH command lines/key paths are not stored in evidence; tool argv is stored. Database/output storage is plaintext under the existing local-user trust boundary.

## Threat model

| Threat | Enforced boundary | Residual limit |
| --- | --- | --- |
| Prompt injection or model scope expansion | Proposal-only parsing, static grants, explicit plan approval, independent root policy | Model may generate misleading words; no machine action follows those words alone |
| Shell/argument injection | Strict objects, private single-IP validation, integer ports, fixed executable/argv, no shell | Trusted installed Nmap/Python/SSH packages and kernel remain dependencies |
| Forged/replayed approval | Dedicated HMAC secret, exact plan hash/expiry, one-use application state and remote run ledger | A compromised application host with signing-secret access is privileged within the independently fixed remote target scope |
| Read-only account escalation | Different username/key/trust files/protocol/secret; RO account and helper unchanged | Separate identity and account permissions need administrator verification before enabling |
| Runaway process/output | Linux limits, process group cleanup, independent deadlines and output caps | No claim of full container/cgroup isolation; live Linux controls still need acceptance testing |
| Lost connection/emergency stop | Signed cancel/preemption, durable unconfirmed state, fail-closed new execution | Network partitions can delay confirmation; supervisor deadline is the final bound |
| Wrong physical network/device | Exact target allowlists and root-owned isolated-policy attestation | Routing/NAT/topology cannot be proven from IP literals alone; no real target may be authorized before manual containment verification |
| Unrelated capture/active MITM | No live capture or MITM operation exists in the executable protocol | Future modules require separate interface/privilege/containment design and approval |
| Malicious local API client | Localhost binding, host/origin/CSP controls, no model HTTP callback | Existing API has no user authentication; trusted local callers are operators. Do not expose it through LAN/proxies/mobile access |

## Packet and future interception work

Capture planning requires one named interface (never `any`), one target, at most 30 seconds/500 packets/2 MiB, no promiscuous mode and short snap length. The plan is **blocked and non-executable** in this phase. Future implementation must independently enforce exact file-size limits (not just dumpcap's approximate autostop), secure storage, interface/network bindings and capture privileges. An arbitrary interface string is not an authorization grant.

Offline upload accepts at most 2 MiB/500 packets of classic Ethernet PCAP 2.4. It returns a SHA256 and coarse IPv4 TCP/UDP/ICMP/other counts, not payloads, decryption or device attribution. PCAPNG, VLAN/IPv6 interpretation and rich protocol analysis are not implemented. No packet capture privileges were granted. See MITM_LAB_DESIGN.md for later isolated-hotspot requirements.

References: [dumpcap controls](https://www.wireshark.org/docs/man-pages/dumpcap.html), [capture privileges](https://wiki.wireshark.org/CaptureSetup/CapturePrivileges), [Python process sessions](https://docs.python.org/3/library/subprocess.html).

## Containment interlock revision

The current agent requires fresh peer-authenticated root-verifier checks of live nftables state before reservation, immediately before Nmap exec, and after completion. Root-owned policy binds the dynamic account UID/GID and current boot ID; missing or stale state denies execution. No cached success stamp grants authority. The new verifier is a separately reviewed privileged component, not a capability on the execution account. See [CONTAINMENT_DEPLOYMENT.md](CONTAINMENT_DEPLOYMENT.md) for unexecuted commands, trust/race limits, Windows ACLs and encrypted secret transfer. No deployment has been approved or applied.
