# Incident Response & Remediation

How each detection in this lab would be handled in a real incident, and how to
remediate the specific attacks that were simulated. The process follows the
**NIST SP 800-61** incident response lifecycle, matching the playbook section in
the project report.

> Scope note: this document covers detection and response for the six scenarios
> run in this lab. Automated/active response, a brute-force alerting monitor and
> a data-exfiltration scenario were **not** implemented and are listed as future
> work, not as controls in place.

---

## 1. Incident response lifecycle (NIST SP 800-61)

| Phase | What happens | In this lab |
|-------|--------------|-------------|
| **Preparation** | Tooling, logging and baselines in place before an incident | Wazuh 5.0 deployed, agents active, syslog / Windows Event / FIM collected |
| **Detection & Analysis** | Identify and scope the event | Findings in Threat Hunting, mapped to MITRE ATT&CK |
| **Containment** | Stop the spread | Block source IP, disable/remove rogue accounts, isolate host |
| **Eradication** | Remove attacker artifacts | Delete malicious files/accounts, close the entry vector |
| **Recovery** | Return to known-good | Restore snapshot, rotate credentials, re-enable services |
| **Post-incident** | Learn and improve | Record rule ID → technique → timeline; tune detections |

### General response checklist (any finding)
1. **Scope** — which agent, source IP, user and time (`wazuh.agent.name`,
   `source.ip`, `user.name`, `@timestamp`, Event ID).
2. **Confirm** — verify on the host: `auth.log` / Event Viewer, `id`,
   `net localgroup Administrators`, `ls -l`.
3. **Contain** — block the source at the firewall; disable or remove the rogue
   account; isolate the host if active compromise is suspected.
4. **Hunt** — look for related persistence: new SSH keys
   (`~/.ssh/authorized_keys`), cron jobs, systemd units, scheduled tasks, run
   keys, other new accounts, additional SUID files, successful logons (4624)
   from the same source.
5. **Recover & document** — restore from a known-good snapshot, rotate affected
   credentials, and record the rule ID, MITRE technique and full timeline.

---

## 2. Per-attack remediation

### Attack 1 — SSH brute force (Ubuntu)
**Detection:** repeated `Failed authentication attempt` findings from one source IP.
**Contain / remediate:**
- Block the source IP (`sudo ufw deny from <ip>` or firewall rule).
- Lock or reset the targeted account; remove the weak lab account: `sudo userdel -r labuser`.
- Enforce key-based SSH auth, disable password auth (`PasswordAuthentication no`),
  and add `fail2ban` or a Wazuh active-response block.
- **Harden:** restrict SSH exposure, use strong/rotated credentials, consider MFA.

### Attack 2 — Backdoor sudo account (Ubuntu)
**Detection:** `New user account created` + `User added to privileged group sudo`.
**Contain / remediate:**
- Remove the rogue account: `sudo userdel -r backdoor-admin`.
- Audit `sudo` / `wheel` membership (`getent group sudo`) and `/etc/sudoers.d/`.
- Review `auth.log` for how/when it was created and by which session.
- **Harden:** alert on all privileged-group changes; least-privilege review.

### Attack 3 — SUID root shell in /tmp (Ubuntu)
**Detection:** custom rule — `SUID or SGID file in a user-writable directory` (high).
**Contain / remediate:**
- Remove the file: `sudo rm -f /tmp/.poc-bash`.
- Scan for other SUID/SGID files: `find / -perm /6000 -type f 2>/dev/null`.
- Investigate how root was obtained in the first place (the real root cause).
- **Harden:** mount `/tmp` with `nosuid,noexec,nodev`; keep the SUID monitoring
  rule in place.

### Attack 4 — SMB brute force (Windows)
**Detection:** `Logon failed - <user>` findings, Event **4625**, LogonType 3.
**Contain / remediate:**
- Block the source IP at the Windows firewall; restrict SMB (445) exposure.
- Confirm the targeted account doesn't exist / isn't valid; lock if it does.
- **Harden:** enforce account lockout policy, strong passwords, SMB signing (on
  by default on Win11), and limit network logon rights.

### Attack 5 — Rogue local admin (Windows)
**Detection:** `New user account created` (4720) + `User added to privileged group
Administrators` (4732).
**Contain / remediate:**
```powershell
net localgroup Administrators poc-user /delete
net user poc-user /delete
```
- Audit `net localgroup Administrators` for other unexpected members.
- Trace the `SubjectLogonId` to the session that made the change.
- **Harden:** alert on all Administrators-group changes; review who can create accounts.

### Attack 6 — Network reconnaissance / nmap (Ubuntu)
**Detection:** `SSH connection closed before authentication` from the scanner IP.
**Contain / remediate:**
- Recon alone isn't a breach, but treat the source as hostile: block/monitor it
  and watch for follow-on brute force or exploitation.
- **Harden / improve visibility:** enable `ufw` logging so dropped-port probes are
  also recorded (only the open SSH service was visible here), and reduce the
  exposed attack surface.

---

## 3. Pending lab cleanup

For a clean lab state, confirm these on the victims (several were left in place
after the demos):
- **Ubuntu:** `backdoor-admin` removed; `/tmp/.poc-bash` removed; the SUID
  `<localfile>` block removed from `ossec.conf` and the agent restarted.
- **Windows:** `poc-user` removed from Administrators and deleted; failed-logon
  audit returned to its prior setting.
- **Kali:** `~/poc-passwords.txt` removed.

Restoring each VM's pre-attack snapshot is the simplest way to guarantee a clean
baseline.

---

## 4. Recommended next steps (not yet implemented)

- A **brute-force alerting monitor** (count-based: N failures from one source in
  a window) to turn individual low findings into a single actionable alert.
- **Active / automated response** (e.g. auto-blocking a source IP on a threshold).
- A **data-exfiltration** detection scenario.
- **Firewall / network-device log** collection for broader coverage.
