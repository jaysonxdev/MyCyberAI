# Revised containment deployment — NOT approved or executed

This supersedes the old standalone nftables/provisioning sequence. The operator approved implementation/preparation only. All commands below are proposals for a later approval. Production and `mycyberai_ro` are excluded. No account, credential, capability, firewall, systemd service or SSH deployment has been performed.

## Implemented interlock

The execution protocol is now **`mycyberai-lab-v2`**. The client imports that exact constant; an older v1 forced-command helper rejects it rather than silently executing without containment. The updated helper rejects v1 requests. The read-only SSH protocol is unchanged. Upgrade only the new execution package together; no production restart is authorized.

The unprivileged runner has **no** sudo or CAP_NET_ADMIN. A new root-owned, socket-activated verifier accepts only `{operation:check, nonce, policy_hash}` from the dynamically resolved `mycyberai_lab` UID/primary GID. It runs exactly `/usr/sbin/nft -j -nn list table inet mycyberai_lab_acceptance`, never a caller-selected command. The nft query is limited to 2 seconds/64 KiB; the socket request/response and service lifetime are bounded. Service capabilities are restricted to CAP_NET_ADMIN, filesystems read-only, and address families restricted to Unix/netlink. CAP_NET_ADMIN is nevertheless powerful: compromise of this new privileged verifier is a trust-boundary risk requiring review. It is not granted to the execution account.

The runner verifies socket ownership/mode, root peer credentials, a new random nonce, policy hash, UID/GID, current boot ID and exact fixed-profile rule digest. There is no cached approval stamp. The verifier reads live kernel state for each query. Only listing metadata, handles and counter values are ignored; unexpected objects, chain settings, rule order/matches/verdicts or table flags reject.

Checks occur before run reservation, inside the unprivileged Nmap child's pre-exec hook after resource restrictions, and after process completion. A failed pre-exec check prevents Nmap exec. A failed final check prevents successful evidence publication. Cancellation still works without containment. Existing runner deadlines are reduced by verification time, not reset.

UID and GID come from current account/group lookup, must be nonzero, and the account's primary GID must match the dedicated group. They need not equal one another. Both runner real/effective identity and verifier Unix peer credentials are checked. The policy records the dynamically resolved numbers and current `/proc/sys/kernel/random/boot_id`. A changed UID/GID or reboot rejects old approval even if someone restores the firewall table. Missing service/socket/rules, unreadable state and unsupported nft JSON representation also reject.

This is a pre-execution interlock, not an atomic lock on the kernel firewall or protection against a hostile root administrator. Administrative removal after the final pre-exec check cannot be made impossible by this code; the final check rejects success but cannot undo packets already sent. Do not edit containment during a run. Continuous kernel enforcement is the installed firewall; production-grade hostile-admin protection requires a stronger isolation architecture. Real Linux/systemd/nft behavior remains unverified until approved acceptance.

## Files and privileges proposed

| Path | Owner:group / mode | Purpose |
|---|---|---|
| New `mycyberai_lab` user/group | Dynamic UID/GID; disabled password; no privileged groups | Restricted execution identity |
| `/home/mycyberai_lab`, `.ssh` | root:root / 0755 | Account cannot replace authorization |
| New `authorized_keys` | root:root / 0644 | One source-restricted forced key |
| `/opt/mycyberai-lab`, `lab_runner` | root:root / 0755 | Trusted code |
| Seven Python files | root:root / 0644 | Original four + containment, verifier and renderer |
| `/etc/mycyberai-lab` | root:mycyberai_lab / 0750 | Root-controlled configuration |
| `policy.json` | root:mycyberai_lab / 0640 | Scope + identity + current boot approval |
| `approval.key` | root:mycyberai_lab / 0440 | Separate 32-byte signing secret |
| `/var/lib/mycyberai-lab` | mycyberai_lab:mycyberai_lab / 0700 | Replay/cancellation ledger |
| New systemd units | root:root / 0644 | Fixed read-only privileged verifier |
| `/run/mycyberai-lab-guard` | root / 0755 | Non-writable socket directory |
| `check.sock` | root:mycyberai_lab / 0660 | Peer-authenticated verification |
| `/root/mycyberai-lab-staging` | root:root / 0700 | Temporary secret decryption/recipient key |

No global sshd, sudoers, Nmap capability, routing, NAT, inbound firewall, network interface, RO identity or production launcher changes are proposed. Existing objects with these names must cause a stop, not an overwrite. Review package hashes against the committed source before any root process starts.

## 1. Console preflight and account creation (privileged approval item)

Use the VMware console, not a personal SSH identity in the application. Read-only checks first:

```bash
getent passwd mycyberai_lab
getent group mycyberai_lab
command -v python3
command -v nft
command -v openssl
test -f /usr/bin/nmap
sudo nft -nn list ruleset
sudo systemctl cat mycyberai-lab-guard.socket
```

Existing account/group/deployment or a missing prerequisite is a review stop. No package installation is authorized. Save a protected before-state record of existing firewall/RO metadata for comparison, without dumping private keys.

Only after separate approval and confirming absence:

```bash
sudo adduser --disabled-password --gecos '' --shell /bin/sh mycyberai_lab
id mycyberai_lab
getent group mycyberai_lab
sudo -l -U mycyberai_lab
sudo install -d -o root -g root -m 0700 /root/mycyberai-lab-staging
```

The shell is only sshd's forced-command launcher, not an unrestricted login grant. Verify no sudo authorization, privileged groups or alternative global authentication bypass. Stop if that cannot be established without broader SSH changes.

## 2. Protected signing-secret transfer and exact Windows ACLs

No plaintext signing secret is transferred through clipboard, chat, a shared folder or ordinary SCP. Use pinned-recipient CMS encryption. The recipient private key remains on Kali in the root-only staging directory; only its public DER certificate and encrypted CMS file cross the transfer channel. No existing personal or RO SSH key is used. This requires existing OpenSSL and Windows PowerShell 5.1; install nothing automatically.

After approval, create a short-lived encryption recipient on the VM console:

```bash
sudo openssl req -new -x509 -newkey rsa:3072 -nodes -days 1 \
  -subj /CN=MyCyberAI-Lab-Transfer \
  -addext keyUsage=critical,keyEncipherment,dataEncipherment \
  -addext extendedKeyUsage=1.3.6.1.4.1.311.80.1 \
  -keyout /root/mycyberai-lab-staging/recipient.key \
  -out /root/mycyberai-lab-staging/recipient.pem
sudo chmod 0600 /root/mycyberai-lab-staging/recipient.key
sudo openssl x509 -in /root/mycyberai-lab-staging/recipient.pem -outform DER \
  -out /root/mycyberai-lab-staging/recipient.cer
sudo sha256sum /root/mycyberai-lab-staging/recipient.cer
```

Transfer **only** `recipient.cer` using an existing operator-approved file carrier and compare its DER SHA256 against the trusted console. Transfer no recipient private key. No VMware share, network or transport is enabled automatically; if no approved carrier exists, stop. File staging for the incoming reviewed code/public certificate/ciphertext is `/home/kali/mycyberai-lab-review` on the VM and `artifacts/lab-transfer` in the Windows workspace; verify these are new dedicated directories, not symlinks or unrelated data, before using them. The carrier may be untrusted for confidentiality because the secret is encrypted, but certificate fingerprint verification is mandatory for recipient authenticity. Never auto-trust a certificate delivered only by that carrier.

Before creating an actual signing secret, test the direct .NET CMS/OpenSSL round-trip with the nonsecret text `MyCyberAI-transfer-probe-v1` and confirm the exact plaintext on the VM. No plaintext secret is printed during the real workflow. CMS interoperability is not yet runtime-tested here. Do not proceed on failure or remove encryption to make transfer work.

Windows commands, after approval, reviewed script execution under the operator's permitted policy, and the pinned public certificate:

```powershell
Set-Location C:\Users\Example\Desktop\cybersecurity_AI
# Replace only with the actual console-verified public certificate SHA256:
.\scripts\Prepare-LabPrivateFiles.ps1 `
  -RecipientCertificate .\artifacts\lab-transfer\recipient.cer `
  -VerifiedRecipientSHA256 '<64_HEX_DIGITS_VERIFIED_ON_CONSOLE>' `
  -ApprovedProvisioning

$labPrivateDir = Join-Path $env:USERPROFILE '.ssh\mycyberai-lab-private'
$labIdentity = Join-Path $labPrivateDir 'mycyberai_lab_exec'
Test-Path -LiteralPath $labIdentity
# If absent only: generate the separate identity; enter the reviewed passphrase choice interactively.
ssh-keygen -t ed25519 -f $labIdentity -C MyCyberAI-lab-only
.\scripts\Set-LabIdentityAcl.ps1 -ApprovedProvisioning
Get-Acl -LiteralPath $labPrivateDir,$labIdentity,(Join-Path $labPrivateDir 'mycyberai_lab_approval.key') |
  Select-Object Path,Owner,Sddl
```

`-ApprovedProvisioning` is a script guard, not a substitute for user approval. Do not change or bypass execution policy to run these scripts. On this host script-file execution was blocked; parsing passed, but the nonsecret ACL fixture could not run. Obtain an approved signing/execution method first.

The pure constructors in `scripts/LabAcl.ps1` define these DACLs:

- New private directory: current operator SID as owner; protected DACL; exactly operator FullControl and SYSTEM (`S-1-5-18`) FullControl, inheritable to child files/directories. Created with that DACL atomically under .NET Framework/PowerShell 5.1. No existing `.ssh` ACL changes.
- New private SSH identity and signing file: operator owner; protected DACL; exactly operator Read and SYSTEM FullControl; no inherited or other allow entries. File content is never printed/read by the ACL setter. The operator owns the directory and can replace files/change their ACL; this does not defend against a compromised operator or local administrator.
- During initial generation, protected directory inheritance prevents a transient broadly readable file. Failures leave only protected artifacts for explicit inspection; no automatic overwrite/retry.

The credential prep script generates 32 random signing bytes, writes them exclusively within that protected directory, and uses direct .NET EnvelopedCms with AES-256-CBC to encrypt the binary bytes to DER `approval.cms`. Plaintext is not passed through a cmdlet parameter or pipeline where PowerShell module logging could capture it. Plaintext exists only in local process memory and the protected signing file; it is not a command argument or console output. Secret-containing memory clearing is best effort, not a guarantee against process inspection. Copy only `approval.cms` and the new `.pub` key to the approved VM staging input. The execution transport disables agent/password/certificate fallback; unattended private-key passphrase usability remains an explicit operator choice, never a reason to weaken an existing key.

Decrypt on Kali, after the source files are confirmed to be the ciphertext intended for this new recipient:

```bash
sudo openssl cms -decrypt -inform DER \
  -in /home/kali/mycyberai-lab-review/approval.cms \
  -recip /root/mycyberai-lab-staging/recipient.pem \
  -inkey /root/mycyberai-lab-staging/recipient.key \
  -out /root/mycyberai-lab-staging/approval.key
```

The decrypted binary file is plaintext secret material, stays in the root-only directory and must be cleaned up after installation. Verify its size is exactly 32 bytes without displaying it; reject any mismatch. No secret hash is needed in chat/logs. Secure deletion from SSDs/VM snapshots cannot be guaranteed.

## 3. Install reviewed files and fixed key (privileged approval item)

The following source paths must contain reviewed copies of the current committed files. No automatic download or code update occurs.

```bash
sudo install -d -o root -g root -m 0755 /opt/mycyberai-lab
sudo install -d -o root -g root -m 0755 /opt/mycyberai-lab/lab_runner
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/lab_runner/__init__.py /opt/mycyberai-lab/lab_runner/__init__.py
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/lab_runner/protocol.py /opt/mycyberai-lab/lab_runner/protocol.py
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/lab_runner/process.py /opt/mycyberai-lab/lab_runner/process.py
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/lab_runner/agent.py /opt/mycyberai-lab/lab_runner/agent.py
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/lab_runner/containment.py /opt/mycyberai-lab/lab_runner/containment.py
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/lab_runner/containment_service.py /opt/mycyberai-lab/lab_runner/containment_service.py
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/lab_runner/render_containment.py /opt/mycyberai-lab/lab_runner/render_containment.py
sudo install -d -o root -g mycyberai_lab -m 0750 /etc/mycyberai-lab
sudo install -d -o mycyberai_lab -g mycyberai_lab -m 0700 /var/lib/mycyberai-lab
sudo install -o root -g mycyberai_lab -m 0440 /root/mycyberai-lab-staging/approval.key /etc/mycyberai-lab/approval.key
sudo install -d -o root -g root -m 0755 /home/mycyberai_lab/.ssh
sudo chown root:root /home/mycyberai_lab
sudo chmod 0755 /home/mycyberai_lab
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/authorized_keys /home/mycyberai_lab/.ssh/authorized_keys
```

`authorized_keys` contains exactly one line, with the new public key only:

```text
from="192.168.236.1",restrict,command="/usr/bin/python3 -I -B /opt/mycyberai-lab/lab_runner/agent.py" ssh-ed25519 <NEW_PUBLIC_KEY> MyCyberAI-lab-only
```

Before installing authorized_keys, compare the new public-key SHA256 fingerprints on Windows and the trusted VM console using ssh-keygen -lf on the .pub files. Reject mismatches; a file carrier cannot choose the authorized key. No global sshd configuration or restart. Console-verify the host's public fingerprint and create a separate `mycyberai_lab_known_hosts` inside the new Windows private directory; never auto-enroll or modify RO trust. Verify Nmap ownership/no setuid/no capabilities before enablement.

## 4. Render, review and apply containment (privileged approval item)

Generate root-owned candidate files by redirecting inside the root-only staging directory. No numeric UID/GID is assumed. The renderer only prints JSON and does not apply it.

```bash
sudo sh -c 'umask 077; /usr/bin/python3 -I -B /opt/mycyberai-lab/lab_runner/render_containment.py --kind rules > /root/mycyberai-lab-staging/containment.json'
sudo sh -c 'umask 077; /usr/bin/python3 -I -B /opt/mycyberai-lab/lab_runner/render_containment.py --kind policy > /root/mycyberai-lab-staging/policy.json'
sudo cat /root/mycyberai-lab-staging/containment.json
sudo cat /root/mycyberai-lab-staging/policy.json
sudo nft --check --json --file /root/mycyberai-lab-staging/containment.json
```

These are nonsecret policy/rule files. Review the current account identity and boot ID against their contents. Initial policy has no targets, so no experiment can execute. The fixed rules implement numeric UID matches, IPv4/TCP, loopback destination port 8765, the existing established SSH reply exception, and final UID drop. They include explicit protocol checks; no shell-generated nft fragments, wildcard targets or variable port inputs are accepted. Only this named table is queried/created. Other UIDs continue through policy accept, without overriding other chains' drops. Existing rules are not flushed or replaced.

Only if the named table is absent and the exact candidates are approved:

```bash
sudo nft --json --file /root/mycyberai-lab-staging/containment.json
sudo install -o root -g mycyberai_lab -m 0640 /root/mycyberai-lab-staging/policy.json /etc/mycyberai-lab/policy.json
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/deployment/mycyberai-lab-guard.socket /etc/systemd/system/mycyberai-lab-guard.socket
sudo install -o root -g root -m 0644 /home/kali/mycyberai-lab-review/deployment/mycyberai-lab-guard@.service /etc/systemd/system/mycyberai-lab-guard@.service
sudo systemd-analyze verify /etc/systemd/system/mycyberai-lab-guard.socket /etc/systemd/system/mycyberai-lab-guard@.service
sudo systemctl daemon-reload
sudo systemctl start mycyberai-lab-guard.socket
```

`daemon-reload` makes systemd read the new units; it does not restart sshd or production. The verifier is privileged and receives CAP_NET_ADMIN solely to read nft state. There is no rule-writing endpoint, sudo command or experiment execution path in it. Its exact code and unit restrictions require review before this new privilege is approved.

No `systemctl enable`, boot ruleset save or automatic policy refresh is proposed. On reboot the volatile table/socket is absent unless independently restored; either absence denies execution. Even if both are restored, the old approved boot ID denies execution. Reapproval requires deliberate current-boot candidate review and policy installation; do not regenerate/apply automatically at boot or loosen verification to accommodate unsupported nft output.

## 5. Approval-specific acceptance, not production enablement

Run on a new localhost verification instance/database only. Its LAB paths point inside `%USERPROFILE%\.ssh\mycyberai-lab-private`; RO paths are unchanged. Verify restricted diagnostics first. Provision the owned 180-second `127.0.0.1:8765` listener from KALI_PROVISIONING_APPROVAL.md. Export its fresh approved 15-minute target object to `/home/kali/mycyberai-lab-review/target.json`, then review/install a new candidate:

```bash
sudo sh -c 'umask 077; /usr/bin/python3 -I -B /opt/mycyberai-lab/lab_runner/render_containment.py --kind policy --target-file /home/kali/mycyberai-lab-review/target.json > /root/mycyberai-lab-staging/policy-with-target.json'
sudo cat /root/mycyberai-lab-staging/policy-with-target.json
sudo install -o root -g mycyberai_lab -m 0640 /root/mycyberai-lab-staging/policy-with-target.json /etc/mycyberai-lab/policy.json
```

Renderer rejects other addresses, ports and grants expiring more than 15 minutes ahead. Every experiment still needs the existing exact-plan approval. Initial expected result is only port 8765 open, real provenance, exit zero and valid audit; never exploit success. Wrong identity, missing/modified rules, bad pin/signature and stale boot must deny without Nmap exec. Reboot testing itself needs separate explicit approval; fixture coverage is not permission to reboot the VM. Run removal/restart tests only in a supervised acceptance window with no active experiments and restoration candidates ready. Do not scan a prohibited address to prove rejection.

## Rollback (separate approved actions)

Rollback has mandatory verification gates, not a timed wait. Never infer termination from RuntimeMaxSec=5, TimeoutStopSec=1, a successful signal command, a disconnected SSH session or a stopped listening socket. Do not remove containment while any experiment or verifier process may remain alive. If process state cannot be verified, stop rollback and keep containment installed.

1. Activate the existing emergency stop. Disable/stop only the identified verification application and confirm its model/runner requests have stopped; never stop production. Preserve audit records and inspect remote-stop confirmation.
2. Revoke only the new authorized key and disable the new account launcher. Record the verified execution UID before any account deletion. Request termination only of identified acceptance processes.

```bash
sudo truncate -s 0 /home/mycyberai_lab/.ssh/authorized_keys
sudo usermod --shell /usr/sbin/nologin mycyberai_lab
# After verifying this is the newly created dedicated identity:
id mycyberai_lab
sudo pkill -TERM -u mycyberai_lab
pgrep -a -u mycyberai_lab
```

A pgrep exit status of 1 means no matching process, not an inspection failure. Any other error, a live process, uncertain UID attribution or an unconfirmed remote stop is a STOP condition. Reconcile the run ledger and inspect process/cgroup state; do not delete ledger entries or clear a lock to make the check pass. Escalation to SIGKILL, if necessary, is a separate reviewed action against confirmed acceptance PIDs, never an automatic wildcard kill.

3. Stop the guard listening socket to prevent new activations. This does not prove accepted service instances have exited. Enumerate exact active instance unit names, stop those individual instances if needed after review, and verify each instance and its cgroup has no remaining tasks. Inspect MainPID, ControlPID, ActiveState, SubState and cgroup membership; MainPID=0 alone is insufficient.

```bash
sudo systemctl stop mycyberai-lab-guard.socket
sudo systemctl list-units --all 'mycyberai-lab-guard@*'
sudo systemctl show mycyberai-lab-guard.socket -p ActiveState -p SubState
# For EACH exact instance returned above (substitute the inspected name, not a wildcard):
# sudo systemctl stop <EXACT_INSTANCE_UNIT>
# sudo systemctl show <EXACT_INSTANCE_UNIT> -p ActiveState -p SubState -p MainPID -p ControlPID -p ControlGroup
# sudo systemd-cgls --all <EXACT_CONTROL_GROUP_FROM_SHOW>
```

Verify the socket is no longer listening, all identified verifier instances are stopped, their cgroups contain no tasks, no orphaned verifier/nft child remains, and no execution-UID process remains. Unit runtime/stop limits are safeguards, not evidence that these conditions hold. If the checks are unavailable or ambiguous, preserve the firewall and obtain operator assistance.

4. **Only after the preceding termination checks all pass**, remove only the new table and unit files:

```bash
sudo nft delete table inet mycyberai_lab_acceptance
sudo rm -- /etc/systemd/system/mycyberai-lab-guard.socket /etc/systemd/system/mycyberai-lab-guard@.service
sudo systemctl daemon-reload
# Empty runtime directory only; rmdir must refuse unexpected contents:
sudo rmdir -- /run/mycyberai-lab-guard
```

5. Remove only acceptance-created package/config files after the same checks. Preserve replay/audit evidence by sealing the ledger directory root:root/0700. Account/home removal is permitted only for a confirmed newly created identity after evidence retention; private-group removal is conditional on the group still existing and being unused. No recursive evidence deletion, global firewall restore or existing-account removal is proposed.

Recipient and transfer cleanup after verifying successful installation (or rollback), exact files only:

Package/config cleanup, only after the process checks above and confirming all objects were newly created:

```bash
sudo rm -- /opt/mycyberai-lab/lab_runner/__init__.py /opt/mycyberai-lab/lab_runner/protocol.py /opt/mycyberai-lab/lab_runner/process.py /opt/mycyberai-lab/lab_runner/agent.py
sudo rm -- /opt/mycyberai-lab/lab_runner/containment.py /opt/mycyberai-lab/lab_runner/containment_service.py /opt/mycyberai-lab/lab_runner/render_containment.py
sudo rm -- /etc/mycyberai-lab/approval.key /etc/mycyberai-lab/policy.json
sudo rmdir -- /opt/mycyberai-lab/lab_runner /opt/mycyberai-lab /etc/mycyberai-lab
sudo chown root:root /var/lib/mycyberai-lab
sudo chmod 0700 /var/lib/mycyberai-lab
sudo deluser --remove-home mycyberai_lab
# Only if the private group still exists and is unused:
sudo delgroup mycyberai_lab
```

Keep the audit ledger sealed. Use `rmdir` for empty new staging directories only after an exact file inventory. Recipient-secret cleanup:

```bash
sudo rm -- /root/mycyberai-lab-staging/recipient.key /root/mycyberai-lab-staging/recipient.pem /root/mycyberai-lab-staging/recipient.cer
sudo rm -- /root/mycyberai-lab-staging/approval.key
```

On Windows, remove only acceptance-created files from the new private directory, using `Remove-Item -LiteralPath` on individually reviewed paths (identity, `.pub`, signing file, CMS and lab known_hosts); then remove the empty directory. Do not recursively delete `.ssh`, alter existing ACLs or delete RO files. Stop verification and remove its process-local LAB variables; no production/environment persistence was changed. Retain/delete reports only with explicit operator choice. Cleanup of every staged copy must use an exact-path inventory; do not assume encryption or deletion erases backups or VM snapshots.

## Verification status

Automated Windows tests exercise rule/boot/identity/policy checks, fresh peer-bound attestations and rejection before process execution using fixtures. Linux nftables/systemd/capability behavior, real runner SSH, CMS interoperability and applied Windows credential ACLs remain pending. PowerShell syntax parsing passes; this host's execution policy blocked the nonsecret ACL script fixture and was not changed/bypassed. This document is a reviewable proposal, not a claim that deployment or live acceptance succeeded.

Primary references: [nftables](https://netfilter.org/projects/nftables/manpage.html), [JSON schema](https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html), [systemd socket units](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html), [PowerShell CMS](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/protect-cmsmessage), [OpenSSL CMS](https://docs.openssl.org/3.0/man1/openssl-cms/).
