# Windows Attack Simulation & Log Analysis (Wazuh 5.0)

Lab: Windows victim **192.168.152.140** (agent 003, `windows-victim`, service `WazuhSvc`) · Kali attacker **192.168.152.133** · Wazuh manager/dashboard **192.168.152.141** (agent 001).
All steps verified against the official Wazuh **5.0** documentation (Proof-of-Concept guide: *Detecting a brute-force attack* and *Detecting local account manipulation*).

The Windows agent already forwards the **Windows Event Channel** (Application, Security, System) to Wazuh — the default `ossec.conf` has `<localfile><location>Security</location><log_format>eventchannel</log_format></localfile>`, so **no agent config change is needed**. Each Windows event becomes an event in the indexer; decoded ones become findings in **Threat Hunting → Findings**.

Two techniques, both reversible:

| Option | Technique | Windows Event ID | MITRE | Detection |
|--------|-----------|------------------|-------|-----------|
| A | Network-logon brute force from Kali (RDP or SMB) | **4625** (failed logon) | T1110 Brute Force | Out-of-box findings + a custom **Alerting monitor** (the "detection rule" deliverable) |
| B | New local admin account on Windows | **4720** (user created), **4732** (added to admin group) | T1136 / T1098 | Out-of-box `windows` + `normalized-identity` rules — no custom rule |

They're the Windows twins of the Ubuntu brute force (SSH) and privesc (backdoor admin) you already did, so together they give a clean cross-platform story for the report.

---

## Step 0 — Confirm Windows Event logs are flowing (do this first, either option)

On the **Wazuh dashboard**: **Explore → Discover**, index pattern `wazuh-events-v5*`, search:
```
wazuh.agent.name: windows-victim
```
You should see Windows events arriving (System/Security). If nothing appears:
- Agent 003 **Active**? (Agents management → Summary.) If not, on Windows (admin PowerShell): `Restart-Service -Name WazuhSvc`.
- Check the agent read the Security channel: on Windows, `Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'Analyzing event log' | Select-Object -Last 5` — you should see `'Security'` listed.
- `windows` integration enabled? Ruleset management → Overview → **Standard** space → `windows` = Enabled.

---

## Option A — Brute force from Kali → Event 4625

**Edition note:** hosting RDP needs Windows **Pro/Enterprise**. Windows 11 **Home cannot accept incoming RDP**, so on Home use the **SMB** vector instead — it hits port 445 (available on Home) and produces the same 4625 failed-logon events. Both land in Wazuh identically. Tell me your edition if unsure.

### A.1 — Prepare the Windows victim (admin PowerShell)

Audit failed logons (needed for 4625):
```powershell
auditpol /get /subcategory:"Logon"
# if it shows Success only:
auditpol /set /subcategory:"Logon" /failure:enable
```
**Only if using RDP** (Pro/Enterprise), turn it on:
```powershell
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
```
For SMB, nothing to enable if file sharing is already on; confirm port 445 is reachable from Kali: `nc -vz 192.168.152.140 445`.

### A.2 — Run the attack (on **Kali**, 192.168.152.133)

Kali ships Hydra with both modules. Make a 10-password list of wrong passwords:
```bash
printf "wrong%s\n" 1 2 3 4 5 6 7 8 9 10 > ~/poc-passwords.txt
```
**RDP** (Pro/Enterprise):
```bash
hydra -l poc-attacker -P ~/poc-passwords.txt -t 1 rdp://192.168.152.140
```
**SMB** (any edition, incl. Home):
```bash
hydra -l poc-attacker -P ~/poc-passwords.txt -t 1 smb://192.168.152.140
```
`poc-attacker` is a user that doesn't exist, so every attempt fails. Output ends with `1 of 1 target completed, 0 valid password found`.

Verify Windows logged it: **Event Viewer → Windows Logs → Security**, Event ID **4625** for `poc-attacker` (or `auditpol`-driven). 

### A.3 — View the findings (dashboard)

**Threat intelligence → Threat Hunting → Findings**, search:
```
event.action: authentication-failure
```
Expect `Logon failed - poc-attacker` findings for `windows-victim`, `low` severity, integration `windows`, one per attempt. Expand one and check:
- `source.ip` → `192.168.152.133` (Kali)
- `user.name` → `poc-attacker`
- `wazuh.agent.name` → `windows-victim`
- `event.code` / Windows Event ID → `4625`, MITRE T1110

**Screenshot this** for the report.

### A.4 — Build the detection "rule": an Alerting monitor (the brief's detection-rule deliverable)

Wazuh 5.0 ships no frequency/correlation rules, so counting many failures = one Alerting monitor (same pattern as the SSH brute force).

**Explore → Alerting → Monitors → Create monitor:**
- Name: `Repeated authentication failures`
- Type: **Per bucket monitor**; Defining method: **Extraction query editor**
- Frequency: By interval, every **1 minute**
- Indexes: `wazuh-findings-v5-*` (type it, press Enter)

**Define extraction query** (paste, don't type — editor auto-closes brackets):
```json
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "term": { "event.action": "authentication-failure" } },
    { "range": { "@timestamp": { "gte": "{{period_end}}||-5m", "lte": "{{period_end}}", "format": "epoch_millis" } } }
  ] } },
  "aggregations": { "by_source": { "composite": { "sources": [
    { "agent": { "terms": { "field": "wazuh.agent.name" } } },
    { "source_ip": { "terms": { "field": "source.ip" } } }
  ] } } }
}
```
**Add trigger:** name `8 or more failures from one address in 5 minutes`, severity **2 (High)**. Trigger condition:
```json
{
  "buckets_path": { "failures": "_count" },
  "parent_bucket_path": "by_source",
  "script": { "source": "params.failures >= 8", "lang": "painless" }
}
```
**Create.** After the attack, **Explore → Alerting → Alerts** shows one row for `windows-victim` + Kali's IP. **Screenshot** the alert too — that's your detection logic firing on the Windows telemetry.

### A.5 — Cleanup
- Kali: `rm -f ~/poc-passwords.txt`
- Windows (admin PS), only what you turned on:
  ```powershell
  auditpol /set /subcategory:"Logon" /failure:disable
  # if you enabled RDP:
  Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1
  Disable-NetFirewallRule -DisplayGroup "Remote Desktop"
  ```
- Dashboard: wait ~5 min (lets monitor alerts settle), then Explore → Alerting → Monitors → delete `Repeated authentication failures`.

---

## Option B — New local admin account on Windows → Events 4720 / 4732 (out-of-box)

A post-foothold persistence move. The `windows` + `normalized-identity` integrations catch it with zero custom config — the Windows twin of your Ubuntu backdoor-admin test.

### B.1 — Verify audit subcategories (admin PowerShell)
```powershell
auditpol /get /subcategory:"User Account Management","Security Group Management"
# if either shows No Auditing:
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
```
(Both are on by default.)

### B.2 — Run the attack (admin PowerShell on Windows)
```powershell
net user poc-user 'Str0ng-Passw0rd!' /add
net localgroup Administrators poc-user /add
net localgroup Administrators
```
The Administrators list now includes `poc-user`. (Use a password meeting the box's policy, <=14 chars.)

### B.3 — View the findings (dashboard)
**Threat Hunting → Findings**, search:
```
event.action: user-created or event.action: user-added-to-group
```
Expect two findings for `windows-victim`:
- **New user account created** — `event.action: user-created` (Windows 4720)
- **User added to privileged group** — `event.action: user-added-to-group` (Windows 4732); expand it and check `group.name` → `Administrators`, `user.name` → `poc-user`, MITRE Privilege Escalation / Persistence.

**Screenshot this** for the report.

### B.4 — Cleanup (admin PowerShell on Windows)
```powershell
net localgroup Administrators poc-user /delete
net user poc-user /delete
```
(Generates a "user deleted" / "removed from group" finding, which is expected.)

---

## Incident-response notes (for the playbook deliverable)

**On a real "Logon failed" burst or a new admin account:**
1. **Scope** — which agent, source IP, user, when (`wazuh.agent.name`, `source.ip`, `user.name`, `@timestamp`, Event ID).
2. **Confirm** — on the host, Event Viewer → Security for the 4625/4720/4732 chain; `net localgroup Administrators` for rogue members.
3. **Contain** — block the source IP at the firewall; disable/remove the rogue account; reset affected credentials.
4. **Hunt persistence** — new scheduled tasks, services, run keys, other new accounts; successful 4624 logons from the same source.
5. **Recover & document** — restore known-good, rotate creds, record Event ID → finding → MITRE technique and the timeline.

**Detection summary (fill in rule IDs / titles from the dashboard after the runs):**

| Simulation | Finding title | event.action | Windows Event ID | MITRE | Level | Detection |
|------------|---------------|--------------|------------------|-------|-------|-----------|
| RDP/SMB brute force | Logon failed - poc-attacker | authentication-failure | 4625 | T1110 | low (each) | out-of-box + Alerting monitor (>=8/5min) |
| New local admin | New user account created | user-created | 4720 | T1136 | — | out-of-box |
| New local admin | User added to privileged group | user-added-to-group | 4732 | T1098 | — | out-of-box |

---

## Field note (2026-12-27): Hydra SMB vs modern Windows 11 — use NetExec

On the live run, Hydra's SMB module returned `[ERROR] invalid reply from target smb://192.168.152.140:445/`. Port 445 was open, but Hydra's `smb` module negotiates an old SMBv1 dialect and Windows 11 requires SMBv2/3 with signing, so authentication never gets submitted. This is a known Hydra limitation, not a lab misconfiguration.

**Working command — NetExec (`nxc`), the modern SMB tool on current Kali:**
```bash
nxc smb 192.168.152.140 -u poc-attacker -p ~/poc-passwords.txt
```
Each wrong password produces a red `[-]` failed-login line and a Windows **Event 4625** (Logon Type 3, network). Install if missing: `sudo apt update && sudo apt install netexec -y`. On older Kali the tool is `crackmapexec` / `cme` with identical syntax.

Everything downstream is unchanged: findings appear under `event.action: authentication-failure` in Threat Hunting → Findings, and the Alerting monitor (>=8 failures from one source in 5 min) is still the detection-rule deliverable.
