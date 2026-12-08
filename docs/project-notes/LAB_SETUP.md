# Dedicated v0.4 laboratory setup — requires operator approval

**Current revision:** follow [CONTAINMENT_DEPLOYMENT.md](CONTAINMENT_DEPLOYMENT.md), not the older four-file sequence alone. The updated runner requires fresh root-verifier containment and current-boot approval; privileged deployment remains unapproved.

**Nothing in this guide has been executed.** Do not run provisioning, privilege, network, firewall or SSH configuration steps until the user approves the specific setup. Production must not be restarted without approval. The current `mycyberai_ro` account/key/forced command/trusted host files must remain unchanged.

This phase needs a **new** unprivileged `mycyberai_lab` account, a new execution SSH key, a new lab known_hosts file, a separate 32-byte approval-signing secret and an administrator-reviewed root-owned target policy. It does not need sudo, raw-packet capabilities, capture groups or forwarding privileges. Missing dependencies must be reported for approval, never installed automatically.

## Before provisioning

Review LAB_ARCHITECTURE.md and the exact code in `lab_runner/`. Confirm a physically/logically isolated test topology and an owned test service. Do not register the Redmi, household gateway, home subnet, management interface or arbitrary reachable private IPs. No real target is preconfigured. The application restricts one private IPv4 literal per experiment; the independent runner policy must approve the same target grant.

The runner requires Linux Python 3, existing `/usr/bin/nmap`, process groups, Linux resource limits and `prctl(no_new_privs)`. Verify existing Nmap is root-owned, not setuid/setgid, not group/world writable, and has no file capabilities. Do not add capabilities to Nmap. Verify clocks agree closely; signed approvals/deadlines fail closed under significant clock skew. Do not change clocks or network settings automatically to make a failure pass.

## 1. New identity only (manual VM-console administration after approval)

The following examples are reviewable instructions, not permission to execute now. Use the administrator's VMware console, not the read-only helper or an application SSH session.

```bash
sudo adduser --disabled-password --gecos '' --shell /bin/sh mycyberai_lab
id mycyberai_lab
sudo -l -U mycyberai_lab
```

If the account already exists, stop and inspect it instead of recreating it. It must not be in sudo/wheel/docker/disk/adm/lxd/libvirt/wireshark groups and must not have effective Linux capabilities. The helper checks username, UID/EUID equality, non-root identity, effective capabilities and dangerous group memberships. No use of `mycyberai_ro`, a personal identity, `sudo` in a runtime request or root SSH is supported.

Use a fresh Windows key with a name beginning `mycyberai_lab_exec` (not the RO key):

```powershell
$labIdentity = Join-Path $env:USERPROFILE '.ssh\mycyberai_lab_exec'
Test-Path $labIdentity
# Only if absent and after approval:
ssh-keygen -t ed25519 -f $labIdentity -C 'MyCyberAI isolated laboratory execution'
```

Never overwrite an existing key without reviewing its origin. This prototype uses BatchMode with agent/password/certificate fallback disabled, so an unattended execution key must be readable by OpenSSH without a passphrase. If that tradeoff is unacceptable, leave the runner disabled until an approved managed-key design is available. Do not remove protection from a personal/RO key. Restrict NTFS ACLs on the new private identity and signing secret to the operator/service account and SYSTEM. Only `.pub` text may be copied for key authorization; no private-key contents should enter prompts, logs, source control or SQLite.

## 2. Install a separate root-owned helper and private ledger

After reviewing/transferring the source via an approved console/file workflow, install **all four** package files (`__init__.py`, `protocol.py`, `process.py`, `agent.py`) into `/opt/mycyberai-lab/lab_runner/`. Keep the package directory and files root-owned and not group/world writable. Do not install over `/opt/mycyberai/read_only_agent.py`.

Illustrative commands, after replacing reviewed source paths and obtaining approval:

```bash
sudo install -d -o root -g root -m 0755 /opt/mycyberai-lab/lab_runner
# Use reviewed files, one per command; do not copy unrelated source or credentials.
sudo install -o root -g root -m 0644 /REVIEWED/lab_runner/__init__.py /opt/mycyberai-lab/lab_runner/__init__.py
sudo install -o root -g root -m 0644 /REVIEWED/lab_runner/protocol.py /opt/mycyberai-lab/lab_runner/protocol.py
sudo install -o root -g root -m 0644 /REVIEWED/lab_runner/process.py /opt/mycyberai-lab/lab_runner/process.py
sudo install -o root -g root -m 0644 /REVIEWED/lab_runner/agent.py /opt/mycyberai-lab/lab_runner/agent.py
sudo install -d -o mycyberai_lab -g mycyberai_lab -m 0700 /var/lib/mycyberai-lab
sudo install -d -o root -g mycyberai_lab -m 0750 /etc/mycyberai-lab
```

The ledger holds replay reservations, terminal states, cancellation markers and an execution lock. It must not be shared with the RO helper or be a symlink. The helper rejects insecure ownership/modes. Do not delete live ledger entries; replay reservations are a safety control. Long-term cleanup/retention is a future operator-managed task after all corresponding approvals have expired and runs are known terminal.

## 3. Separate signing secret and root-owned scope policy

Generate a new random **32-byte binary** secret locally only after approval, at a path ending `mycyberai_lab_approval.key`. Do not print it. Example generation code is deliberately not run by the application:

```powershell
$approvalPath = Join-Path $env:USERPROFILE '.ssh\mycyberai_lab_approval.key'
Test-Path $approvalPath
# Only if absent, after approval, using existing Python:
$env:NEW_LAB_APPROVAL_PATH = $approvalPath
.\.venv\Scripts\python.exe -c "import os,secrets; from pathlib import Path; p=Path(os.environ['NEW_LAB_APPROVAL_PATH']); f=p.open('xb'); f.write(secrets.token_bytes(32)); f.close()"
Remove-Item Env:NEW_LAB_APPROVAL_PATH
```

Apply restrictive Windows file ACLs. Securely transfer the binary secret through the explicitly approved administrative file workflow; never paste it into chat or the clipboard. Install it as root-owned `/etc/mycyberai-lab/approval.key`, group `mycyberai_lab`, mode `0440`. The helper and broker must use the same bytes. This secret is independent of both SSH private keys and is not stored in the database. Remove temporary transfer copies only after reviewing their exact paths; this guide does not automate deletion.

Start the root-owned `policy.json` with denial:

```json
{"isolated_lab": false, "targets": {}}
```

Mode must be `0640`, owner root, group `mycyberai_lab`; its directory must be root-owned and non-writable by that group. Diagnostics/execution reject an unverified policy. Once topology/containment and an owned target are separately approved, the administrator may set `isolated_lab` true and place the **exact approved target object exported by the Laboratory UI** under `targets[<target-id>]`. Include its identifier, single IP/network, declaration, permitted ports/kinds, expiry, approved status and revision. Do not substitute example addresses, broaden the network, remove expiry or let the application/model write this file. The broker's signed plan and root policy must match byte-canonical data values; copying a stale/different grant fails closed.

No default target policy is shipped. Empty policy means no experiments. A target revocation stops application work immediately; also remove its remote grant administratively for independent protection, or let its short expiry pass. The application cannot do that privileged edit.

## 4. Dedicated forced-command key authorization

Review root ownership of the new account's home/`.ssh`/authorized_keys. For a **new** dedicated account only, an administrator can prepare root-owned paths. Never overwrite existing files without review. Do not touch `mycyberai_ro`.

The new key's single authorized_keys line should restrict the already verified Windows VMware source address and force the new helper:

```text
from="192.168.236.1",restrict,command="/usr/bin/python3 -I -B /opt/mycyberai-lab/lab_runner/agent.py" ssh-ed25519 <NEW_EXECUTION_PUBLIC_KEY_BASE64> MyCyberAI-lab-only
```

The home and authorization files must not be writable by the service account; its ledger is the separate writable directory. Keep the password disabled and do not add an unrestricted second key. No global sshd configuration change or forwarding exception should be needed. If any security change is necessary, stop and obtain approval rather than relaxing restrictions.

## 5. Separate host trust

Create a new dedicated Windows file beginning `mycyberai_lab_known_hosts`, containing exactly one independently verified `192.168.236.131` host key. Verify the public host key and SHA256 fingerprint through the trusted VMware console. Do not modify the RO known_hosts file, auto-enroll a key, disable strict checking or trust an unverified scan. The lab host fingerprint is deliberately configured separately; a previously recorded value must still be verified current before enabling a new execution identity.

The application forces `-F NUL`, one explicit identity, no agent/password/certificate fallback, strict host checking, no host-key updates, forwarding, proxies, TTY or multiplexed master connection. The only remote protocol command is `mycyberai-lab-v1`. JSON data cannot supply command-line arguments to SSH.

## 6. Application enablement after setup acceptance

Do not use this configuration until the preceding manual changes and target containment are approved and verified. Library and `.env.example` defaults remain disabled. The existing Start-MyCyberAI.ps1 is unchanged and does **not** enable lab execution.

```powershell
$env:MYCYBERAI_LAB_ENABLED = '1'
$env:MYCYBERAI_LAB_USER = 'mycyberai_lab'
$env:MYCYBERAI_LAB_KEY_FILE = Join-Path $env:USERPROFILE '.ssh\mycyberai_lab_exec'
$env:MYCYBERAI_LAB_KNOWN_HOSTS = Join-Path $env:USERPROFILE '.ssh\mycyberai_lab_known_hosts'
$env:MYCYBERAI_LAB_HOST_FINGERPRINT = 'SHA256:<INDEPENDENTLY_VERIFIED_HOST_PIN>'
$env:MYCYBERAI_LAB_APPROVAL_KEY_FILE = Join-Path $env:USERPROFILE '.ssh\mycyberai_lab_approval.key'
```

A production restart is a **separate approval**. For initial review, choose an unused localhost port and a separate database. Do not run two application instances against the same database. Missing/insecure credentials, a scope mismatch, bad signature, replay, expired approval, elevated account/binary or unavailable runner must remain an error; never bypass them to make a demo work.

## 7. Acceptance before real lab use

1. Verify new identity/group/ownership, no privileged Nmap mode/capabilities, root-owned code/policy/secret, clocks, source-IP restriction and separate host pin. Preserve the RO setup unchanged.
2. Verify wrong operation, unexpected SSH command, wrong signature, extra arguments, wrong target/ports, expired scope and replay are rejected without tool execution. Operator-approved diagnostics can be signed by the broker's credentials utility; no general shell is required.
3. Start with one owned loopback TCP listener, one explicit port and a short target expiry. A separate root policy must authorize exactly that grant. Do not substitute the phone or home router.
4. Register/authorize the target, create a proposal, inspect the compiled argv/hash and separately approve/execute that exact plan. Inspect raw XML, exit status, timestamps, provenance, summary and audit integrity. Confirm no traffic to other targets/protocols with independently approved containment monitoring.
5. Test deadline/resource/output caps, process-group cleanup, cancellation before/during dispatch, global kill, loss of SSH, and app restart. A remote stop must be confirmed or remain locked/unconfirmed; releasing stop must never replay a run.
6. Only after those checks pass may more owned isolated services be considered, with fresh grants/approvals.

`tests/test_lab_loopback.py` is an opt-in real-Nmap developer acceptance test for Linux with existing `/usr/bin/nmap`; it targets only its own ephemeral loopback listener. Set `MYCYBERAI_LAB_LOOPBACK_TEST=1` explicitly to run it in that approved environment. It is skipped on this Windows host and installs nothing. Windows tests exercise real fixture subprocesses and mock Linux group/resource semantics; they do not prove deployed Linux containment.

## API sequence

The Laboratory UI provides the normal operator path. Equivalent localhost endpoints are documented in README.md. Root policy provisioning is intentionally outside the API. No endpoint creates users, writes SSH/root policy files, adds capabilities, changes firewall/routing, installs executables or grants model execution permissions.

Emergency stop is `POST /api/lab/emergency-stop`. Inspect the run's `remote_stop` field. When unconfirmed, retry `POST /api/lab/runs/{id}/cancel` after restoring the approved connection. Do not edit SQLite to clear the lock or re-execute the proposal. If remote state cannot be verified safely, obtain administrator assistance and leave execution blocked.
