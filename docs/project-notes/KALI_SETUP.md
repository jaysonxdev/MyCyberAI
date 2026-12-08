# Phase 2 manual Kali setup (not executed by MyCyberAI)

Provisioning is now complete (30 October 2026). The user configured the dedicated account and restrictions manually; live application verification confirmed the pinned host, `mycyberai_ro`, UID 1001, real package inventory and installed documentation. See LIVE_KALI_REPORT.md. **Do not rerun the account/key creation or installation steps below on the existing setup.** They are retained as a provisioning reference. The library default remains disabled; Start-MyCyberAI.ps1 explicitly enables the approved dedicated configuration. Never copy a personal key or change sshd_config for this feature.

The design uses Windows OpenSSH, one explicit dedicated identity, one pinned host key, and one fixed remote protocol command. The Kali helper only reads installed package metadata and documentation. It does not invoke discovered tools, even for `--help` or `--version`.

## 1. Review the helper locally

Review `kali_agent/read_only_agent.py` before installation. Its only subprocess is `/usr/bin/dpkg-query` with constant arguments for metadata. Package names and document IDs are data. Installed manual pages are read as raw text (including compressed text), never rendered through groff, a shell, or a pager.

The helper requires Kali's existing Python 3 and dpkg-query; no new dependency installation is part of setup. If they are unavailable, stop and discuss the missing prerequisite rather than installing automatically.

## 2. Create a separate Windows key manually

In your own Windows PowerShell terminal:

```powershell
$keyPath = Join-Path $env:USERPROFILE '.ssh\mycyberai_kali_ro'
Test-Path $keyPath
```

If it already exists, stop and verify its origin; do not overwrite or reuse an unknown identity. Otherwise:

```powershell
ssh-keygen -t ed25519 -f $keyPath -C 'MyCyberAI restricted metadata only'
```

This prototype disables ssh-agent and uses BatchMode, so it cannot unlock an encrypted key interactively. To use this implementation, choose an empty passphrase **only for this dedicated forced-command key** and protect its private file with your Windows account ACL. If you require an encrypted/managed key, leave SSH disabled until a separate credential-provider design is implemented. Never remove protection from a personal key.

Example ACL commands for the new private file only:

```powershell
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $keyPath /inheritance:r /grant:r "${identity}:(R)" 'SYSTEM:(F)'
Get-Content ($keyPath + '.pub')
```

Copy only the `.pub` text to the VM console setup. Never paste private-key contents into chat, an environment variable, a database, or a prompt. The application receives a file path and passes it to OpenSSH; it does not read or log key contents. The key filename must start with `mycyberai_kali_ro`; generic names such as `id_ed25519` are rejected.

## 3. Create an unprivileged Kali account in the VM console

Use your existing administrator's VMware console session, not MyCyberAI:

```bash
sudo adduser --disabled-password --gecos '' --shell /bin/sh mycyberai_ro
id mycyberai_ro
sudo -l -U mycyberai_ro
```

Do not add the account to sudo, docker, disk, adm, or other privileged groups. If an account already exists, inspect it instead of recreating it. Its password must remain disabled. The helper also rejects UID 0. MyCyberAI permits dedicated usernames beginning with `mycyberai_`; the default is `mycyberai_ro`.

The account uses `/bin/sh` as its normal shell because OpenSSH needs a shell to launch a forced command. `nologin` can prevent the helper from starting. The key restriction below, together with a root-owned home/authorized_keys/helper, supplies the command boundary. This is a restricted service identity, not a claim of OS-level sandboxing against every Kali package or a compromised administrator.

## 4. Install the reviewed helper manually

Transfer the reviewed helper file into the VM using the VMware console/shared-file workflow you trust. Do not transfer any private key. Replace `<REVIEWED_HELPER_PATH>` below with the actual local VM path of that file:

```bash
sudo install -d -o root -g root -m 0755 /opt/mycyberai
sudo install -o root -g root -m 0644 <REVIEWED_HELPER_PATH> /opt/mycyberai/read_only_agent.py
sudo chown root:root /home/mycyberai_ro
sudo chmod 0755 /home/mycyberai_ro
sudo install -d -o root -g root -m 0755 /home/mycyberai_ro/.ssh
sudo install -o root -g root -m 0644 /dev/null /home/mycyberai_ro/.ssh/authorized_keys
```

The last command creates a new empty authorized_keys file. Use it only for a newly created dedicated account; do not overwrite an existing file without reviewing and preserving its contents. Keeping the home, `.ssh`, authorized_keys and helper root-owned prevents the service account from replacing its restrictions.

Edit that account's authorized_keys as administrator. Add exactly one line, replacing both placeholders:

```text
from="<WINDOWS_VMNET_IPV4>",restrict,command="/usr/bin/python3 -I -B /opt/mycyberai/read_only_agent.py" ssh-ed25519 <DEDICATED_PUBLIC_KEY_BASE64> MyCyberAI-restricted
```

Find the Windows VMware virtual adapter address manually with this local read-only PowerShell query:

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object InterfaceAlias -Like '*VMnet*'
```

Use the host address that actually reaches the guest; do not assume it is `.1`. `from` limits the accepted source address. `restrict` disables PTY, forwarding, agent/X11 forwarding, and user startup scripts. The forced command ignores any attempted shell command; the helper additionally requires `SSH_ORIGINAL_COMMAND` to equal `mycyberai-readonly-v1`. Do not add an unrestricted second key. Do not enable a password for this account or add global SSH configuration exceptions.

OpenSSH references: [authorized_keys and restrict](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT), [client identity and host-key settings](https://man.openbsd.org/ssh_config). These are design references, not evidence the account is already configured correctly.

## 5. Verify the host key through the VMware console

In Kali's console, display the **public** host key and its fingerprint:

```bash
cat /etc/ssh/ssh_host_ed25519_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256
```

Record the SHA256 fingerprint from this trusted console channel. Do not read the private host key. On Windows, create a **new dedicated** known_hosts file containing exactly one verified public host-key line:

```powershell
$knownHosts = Join-Path $env:USERPROFILE '.ssh\mycyberai_kali_known_hosts'
Test-Path $knownHosts
```

If it exists, review it first; do not overwrite an unknown file. For a new file:

```powershell
'192.168.236.131 ssh-ed25519 <PUBLIC_HOST_KEY_BASE64_FROM_VM_CONSOLE>' | Set-Content -Encoding ascii $knownHosts
ssh-keygen -lf $knownHosts -E sha256
```

Compare the fingerprint character-for-character with the VM console value. This workflow deliberately avoids trust-on-first-use and does not automatically accept `ssh-keyscan` output. A key obtained from the network without independent verification is not sufficient. The adapter accepts exactly one entry for `192.168.236.131`, checks its SHA256 pin before launching SSH, and also enables `StrictHostKeyChecking=yes` during the handshake. Host-key rotation requires manual investigation and repinning; it is never accepted automatically.

## 6. Enable explicitly after review

Keep these settings unset or disabled until steps 1-5 are complete. In the application PowerShell terminal, with real paths and the verified fingerprint:

```powershell
Set-Location 'C:\Users\Example\Desktop\cybersecurity_AI'
$env:MYCYBERAI_KALI_SSH_ENABLED = '1'
$env:MYCYBERAI_KALI_USER = 'mycyberai_ro'
$env:MYCYBERAI_KALI_KEY_FILE = Join-Path $env:USERPROFILE '.ssh\mycyberai_kali_ro'
$env:MYCYBERAI_KALI_KNOWN_HOSTS = Join-Path $env:USERPROFILE '.ssh\mycyberai_kali_known_hosts'
$env:MYCYBERAI_KALI_HOST_FINGERPRINT = 'SHA256:<VERIFIED_FINGERPRINT>'
$env:MYCYBERAI_KALI_SSH_TIMEOUT = '30'
.\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8000 --workers 1
```

The pinned endpoint in this phase is `192.168.236.131:22`. There is no API for changing it. No SSH connection is made on startup. Open Kali Tools Explorer and choose **Verify restricted connection**. Diagnostics must report the expected non-root account and helper protocol. Then choose **Discover / resume inventory**.

Application connection checks cannot independently prove every server-side account restriction. The administrator must inspect root ownership, authorized_keys options, absence of privileged groups, and any other authentication paths. Do not treat a successful protocol reply alone as proof of a secure account.

## 7. Verify restrictions manually before regular use

Use the same explicit identity, dedicated known_hosts and strict options for any manual test. Do not use the personal key or change sshd settings to make a failing test pass.

A successful structured diagnostic probe is conceptually JSON stdin plus the constant command:

```powershell
'{"operation":"diagnostics","offset":0}' | ssh -F NUL -T -i $env:MYCYBERAI_KALI_KEY_FILE -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$env:MYCYBERAI_KALI_KNOWN_HOSTS" -o GlobalKnownHostsFile=NUL -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o ClearAllForwardings=yes -l mycyberai_ro 192.168.236.131 mycyberai-readonly-v1
```

Confirm `read_only: true`, the expected account, a nonzero UID and the correct protocol. The application supplies additional hardening options in `knowledge/ssh.py`.

Then, with the same full connection restrictions, verify that requesting a different remote command is rejected, and that JSON with `operation: shell`, unknown fields, or path traversal is rejected. Do not test scans or exploit tools. Check **Disconnect** and the global **Stop all research** control; both close the current SSH process. Reconnection always requires the operator, including after application restart. Automated tests cover failure cases with mocked processes. Live approved-protocol integration has now also been verified; see LIVE_KALI_REPORT.md. Server ownership and no-sudo configuration were reported as manually verified by the user, not modified or re-provisioned by the application.

## 8. Disable and recover

Disconnect in the Explorer to terminate the active process and inventory request. The kill switch also disconnects and cancels inventory; resuming research does not reconnect SSH. To return to offline-only use:

```powershell
$env:MYCYBERAI_KALI_SSH_ENABLED = '0'
```

Restart the app. Keys remain on disk under your control; no credentials are stored in SQLite. After an interruption, reconnect and resume the staged inventory only while its original two-hour deadline and snapshot still match. If packages changed or the deadline expired, explicitly restart collection. Only a complete consistent snapshot updates installed/not-installed status. A failure preserves the previous published inventory and cached documentation.

Keep the VM on its existing private VMware network. Do not add router port forwarding, internet-facing listeners, bridged exposure, firewall exceptions, root login, or global SSH relaxations for this feature. No such changes are performed by this project.
