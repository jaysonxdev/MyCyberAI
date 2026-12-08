# Minimal deployment checklist — approval still required

No item below authorizes privileged changes, execution enablement or a production restart. Use the exact commands in [CONTAINMENT_DEPLOYMENT.md](CONTAINMENT_DEPLOYMENT.md) only after approval of the corresponding step.

## Before any deployment

- [ ] Freeze reviewed commit and compare every deployment file against `artifacts/predeployment-check/deployment-manifest.json`. STOP on missing, changed or unreviewed files.
- [ ] Confirm production remains on localhost:8000, RO diagnostics work, and no active work will be disrupted. Use a separate localhost verification instance/database. STOP if identity/process/scope cannot be established.
- [ ] Complete the actual intended Windows preparation and Kali decryption rehearsal with disposable material using an already permitted execution environment and approved unprivileged file/console route. Native ACL and local CMS tests do not replace this gate. STOP if scripts are blocked, a recipient/key pin mismatches, decryption differs or no approved route exists. Do not change/bypass execution policy, use personal application SSH credentials or extend the RO protocol.
- [ ] Obtain explicit approval for the dedicated account/files, root verifier capability/unit installation, named nftables table, current-boot policy and short-lived owned-loopback acceptance. STOP if the approval is absent or narrower than an action.

## During the separately approved provisioning window

- [ ] Read-only console preflight: existing identities/paths, Python/Nmap/OpenSSL/nft/systemd versions, firewall/NAT/routing, source hashes and effective authentication. STOP on existing unrelated objects, unavailable dependencies, untrusted parents or authentication bypass. Install nothing automatically.
- [ ] Resolve the new UID/GID dynamically. Create only reviewed new identity/paths; verify no privileged groups/sudo/capabilities. Pin host, recipient and public SSH key independently. Verify exact DACL/Unix ownership/modes; no private material in logs or clipboard. STOP on mismatch; do not relax checks.
- [ ] Validate exact units and nft JSON on Kali; apply only the reviewed named table and start only the guard socket. No global ruleset restore/flush, unit boot enablement, networking change or production restart. STOP on unsupported directives/serialization or altered existing policy.
- [ ] Verify live peer authentication, effective capabilities/cgroups, fresh containment, signed diagnostics and rejected unauthorized requests. Initial policy has no experiment targets. STOP on unavailable/mismatched attestation, wrong UID/GID, old boot approval or unexplained permissions.
- [ ] Separately approve one owned `127.0.0.1:8765` target, `/32`, fresh expiry no more than 15 minutes, exact root grant/revision and exact experiment hash. Execute only through the restricted v2 protocol. STOP on expiry, global kill, unconfirmed stop or any scope mismatch.
- [ ] Record actual XML/output/exit/timestamps/audit and verify cancellation/deadline behavior. A fast successful scan is not proof of mid-run termination. Never claim exploit success or live acceptance from fixtures.

## Stop / rollback

1. Global emergency stop; disable and stop only the identified verification application. Revoke only the new key/launcher and request termination of identified execution processes.
2. Verify the dedicated UID has no processes; reconcile remote-stop state and preserve the ledger. STOP if any process/status is live, unknown or unconfirmed; leave containment in place.
3. Stop the listening guard socket. Enumerate exact accepted instance units; stop reviewed instances and verify stopped state plus empty cgroups, with no verifier/nft descendants or listeners. Time limits, signals and MainPID=0 alone do not establish termination.
4. **Only after all termination gates pass**, remove the new table and unit files, reload systemd and remove the empty runtime directory. Never assume five seconds is sufficient. If verification fails, keep containment and obtain operator assistance.
5. Remove only verified acceptance-created package/config/credential files. Seal and retain audit/replay records. Remove the account/home/group only if newly created and evidence is retained; never touch RO or production files. Use exact-path cleanup, not wildcard/recursive evidence deletion.

## Reboot

No boot persistence or automatic approval refresh is proposed. After reboot, missing service/rules or the old approved boot ID must deny execution even if old files/rules are restored. Reapproval requires a reviewed current-boot policy and verified containment. An actual reboot test needs separate approval. Keep execution disabled until real restricted SSH/Nmap acceptance succeeds.
