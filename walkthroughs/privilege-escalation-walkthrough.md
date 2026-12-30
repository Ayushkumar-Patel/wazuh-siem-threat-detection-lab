# Privilege Escalation — Simulation & Detection (Wazuh 5.0)

Lab: Ubuntu victim **192.168.152.139** (agent 002, `ubuntu-victim`) · Wazuh manager/dashboard **192.168.152.141** (agent 001).
All steps verified against the official Wazuh **5.0** documentation (Proof-of-Concept guide + Data analysis).

Two techniques, both mapping to MITRE **Privilege Escalation (TA0004)**:

| Part | Technique | MITRE | Detection |
|------|-----------|-------|-----------|
| 1 | Backdoor admin account (create user + add to `sudo`) | T1078 / T1098 | Built-in `normalized-identity` rules — **no custom rule needed** |
| 2 | SUID root shell in `/tmp` | T1548.001 (Abuse Elevation Control: Setuid/Setgid) | **Custom decoder + rule + detector** you build |

---

## Part 1 — Backdoor admin account (out-of-the-box detection)

A classic post-foothold move: an attacker creates a local account and adds it to the `sudo` group so they keep root access. Wazuh 5.0's standard `system-auth` + `normalized-identity` integrations catch this with zero config.

### Step 1.1 — Run the attack (on the **Ubuntu victim**, 192.168.152.139)

```bash
sudo useradd -m -s /bin/bash backdoor-admin
sudo usermod -aG sudo backdoor-admin
id backdoor-admin
```
Expected: `id` output **ends with `27(sudo)`**, confirming the account now has admin rights.

### Step 1.2 — View the findings (Wazuh dashboard)

Wait ~1–3 minutes, then **Threat intelligence → Threat Hunting → Findings** tab. Search bar:
```
event.action: user-created or event.action: user-added-to-group
```
Click **Update**. You should see two findings for the Ubuntu agent:

- **New user account created** — `event.action: user-created`
- **User added to privileged group** — `event.action: user-added-to-group`

Expand the "User added to privileged group" finding and check:
- `group.name` → `sudo`
- `related.user` / `user.name` → `backdoor-admin`
- `wazuh.agent.name` → `ubuntu-victim`
- `wazuh.rule.mitre.*` → Privilege Escalation mapping

**Screenshot this** (findings list + one expanded finding) for the report.

### Step 1.3 — Troubleshooting (if no findings)
- Agent active? **Agents management → Summary**, agent 002 should be **Active**. If not: `sudo systemctl restart wazuh-agent` on the victim.
- Integration enabled? **Ruleset management → Overview → Standard space** — `system-auth`, `windows`, `normalized-identity` should show **Enabled**.
- Raw events arriving? **Explore → Discover**, index pattern `wazuh-events-v5*`, search `related.user: backdoor-admin`.

### Step 1.4 — Cleanup (on the **Ubuntu victim**)
```bash
sudo userdel -r backdoor-admin
```
(Ignore any "mail spool not found" message.) This generates a **User account backdoor-admin deleted** finding.

---

## Part 2 — SUID root shell + custom detection rule

A threat actor with root copies a shell to a world-writable dir and sets its SUID bit; any local user running the copy gets a root shell. Wazuh has no stock rule for this, so you build one — this is the "create detection rules" deliverable.

**How it works:** the agent runs a `find` command every 60s → a custom decoder parses each result line → your custom rule raises a `high` finding per SUID/SGID file.

### Step 2.1 — Configure the command (on the **Ubuntu victim**)

Add this block inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`:
```xml
<localfile>
  <log_format>command</log_format>
  <command>find /tmp /var/tmp /dev/shm /home -type f -perm /6000 -printf '%m %u %p\n'</command>
  <alias>suid-sgid-scan</alias>
  <frequency>60</frequency>
</localfile>
```
Then restart the agent:
```bash
sudo systemctl restart wazuh-agent
```
> For production use `<frequency>3600</frequency>` (hourly). 60s is for the demo.

### Step 2.2 — Create the integration (dashboard)

**Ruleset management → Overview → select the Draft space.** In the integrations table: **Actions → Create**.
- Title: `suid_monitoring`
- Category: **System Activity**
- Author: your name → **Create integration**

### Step 2.3 — Create the two decoders

**Ruleset management → Decoders → Draft space → Actions → Create → switch to YAML editor → select the `suid_monitoring` integration.**

**Decoder 1 — root decoder** (lets only `suid-sgid-scan` events into this integration):
```yaml
name: "decoder/core-wazuh-message/0"
metadata:
  author: "Wazuh, Inc."
  date: "2026-06-10T19:32:11Z"
  description: "Base decoder to process Wazuh message format, parses location part and enriches events from a Wazuh agent with host information."
  documentation: ""
  modified: "2026-06-10T19:32:11Z"
  references:
  - "https://documentation.wazuh.com/"
  supports: []
  title: "Wazuh message decoder"
check: "regex_match($wazuh.protocol.location, '^suid-sgid-scan$')"
normalize:
- map:
  - _tmp_json: "parse_json($event.original)"
enabled: true
```
> **If the Draft space already has a `decoder/core-wazuh-message/0`** (e.g. from the brute-force or FIM work), do NOT create a second one — the promotion will fail. Instead edit the existing one and add `|^suid-sgid-scan$` to its `check` regex, e.g. `regex_match($wazuh.protocol.location, 'existing[.]log$|^suid-sgid-scan$')`.

**Decoder 2 — parse the find output.** Actions → Create again, YAML, same integration:
```yaml
name: "decoder/suid-sgid-scan/0"
metadata:
  author: "Custom"
  date: "2026-12-26T00:00:00Z"
  description: "Decoder for the output of the SUID and SGID file search command."
  documentation: ""
  modified: "2026-12-26T00:00:00Z"
  references:
  - ""
  supports: []
  title: "SUID and SGID file search decoder"
parents:
- "decoder/core-wazuh-message/0"
parse|event.original:
- "wazuh: output: 'suid-sgid-scan': <file.mode> <file.owner> <file.path>"
normalize:
- map:
  - event.category: "array_append(file)"
  - event.type: "array_append(info)"
  - event.action: "suid-sgid-file-found"
  - event.dataset: "suid-sgid-scan"
  - event.kind: "event"
enabled: true
```

### Step 2.4 — Create the rule

**Ruleset management → Rules → Draft space → Actions → Create → YAML editor → select `suid_monitoring`.**
```yaml
logsource:
  product: suid_monitoring
tags:
  - attack.privilege-escalation
  - attack.t1548.001
falsepositives:
  - Software that installs SUID programs in a home directory
level: high
status: experimental
enabled: true
detection:
  condition: selection
  selection:
    event.dataset:
      - suid-sgid-scan
mitre:
  tactic:
    id:
      - TA0004
    name:
      - Privilege Escalation
  technique:
    id:
      - T1548
    name:
      - Abuse Elevation Control Mechanism
  subtechnique:
    id:
      - T1548.001
    name:
      - "Abuse Elevation Control Mechanism: Setuid and Setgid"
metadata:
  title: SUID or SGID file in a user-writable directory - {{file.path}}
  author: Custom
  description: >-
    Detects a file with the SUID or SGID bit in /tmp, /var/tmp, /dev/shm, or
    /home. A threat actor can use such a file to regain root privileges.
  references:
    - https://attack.mitre.org/techniques/T1548/001/
  documentation: ''
  supports:
    - ''
```
> Wazuh replaces the `id` with a random UUIDv4 on creation. `level` options: informational / low / medium / high / critical.

### Step 2.5 — Set root decoder & promote (Draft → Test → Custom)

Detectors only run rules from the **Custom** space, so promote twice.
1. **Ruleset management → Overview → Draft space → Space actions → Edit.**
2. Status = **Enabled**; **Root decoder** = `decoder/core-wazuh-message/0`; **Save**.
3. **Space actions → Promote →** type `promote` → **Promote** (moves to **Test**).
4. Select the **Test** space → **Space actions → Promote** → confirm (moves to **Custom**).
5. Wait a few minutes to apply.

### Step 2.6 — Create the detector

**Ruleset management → Detectors → Create detector.**
- Name: `suid_monitoring_detector`
- Data source → **Select indexes/aliases**: `wazuh-events-v5-system-activity`
- Rules section: set space to **Custom**, Integration = `suid_monitoring`
- **Create detector** (ensure it shows **active**; if not, Actions → Start detector).

### Step 2.7 — Run the attack (on the **Ubuntu victim**)
```bash
sudo cp /bin/bash /tmp/.poc-bash
sudo chmod u+s /tmp/.poc-bash
ls -l /tmp/.poc-bash
```
Expected: permissions start `-rwsr-xr-x`, owner `root`. The agent reports it within ~60s.

### Step 2.8 — View the finding

**Threat Hunting → Findings**, search:
```
event.dataset: suid-sgid-scan
```
You should see **SUID or SGID file in a user-writable directory - /tmp/.poc-bash** (level **high**, T1548.001). Expand it:
- `file.mode` → `4755`
- `file.owner` → `root`
- `file.path` → `/tmp/.poc-bash`

**Screenshot this** for the report (it's your custom rule firing).

### Step 2.9 — Cleanup
On the **Ubuntu victim**:
```bash
sudo rm -f /tmp/.poc-bash
```
Remove the `<localfile>` block from `/var/ossec/etc/ossec.conf` and `sudo systemctl restart wazuh-agent`.
In the dashboard: delete `suid_monitoring_detector` (Detectors); in the Draft space delete the `suid_monitoring` rule and `decoder/suid-sgid-scan/0`. Leave `decoder/core-wazuh-message/0` if other use cases share it. Re-promote Draft→Test→Custom to apply the removal. (Or just restore your VM snapshot.)

---

## Incident-response notes (for the playbook deliverable)

**On a real SUID/backdoor-account finding:**
1. **Scope** — which agent, which user, when (`wazuh.agent.name`, `user.name`, `@timestamp`).
2. **Confirm** — on the host, `ls -l` the file / `id` the account; check `/var/log/auth.log` for how it was created and by whom.
3. **Contain** — remove the SUID file / lock or delete the rogue account; review `sudo` group membership.
4. **Hunt for related persistence** — new SSH keys (`~/.ssh/authorized_keys`), cron jobs (`/etc/crontab`, `crontab -l`), systemd units, other SUID files.
5. **Recover & document** — restore from known-good, rotate credentials, record the rule ID, MITRE technique, and timeline.

**Detection summary table (fill in rule IDs from your dashboard after the runs):**

| Simulation | Finding title | event.action / dataset | MITRE | Level | Rule ID |
|------------|---------------|------------------------|-------|-------|---------|
| Backdoor admin account | New user account created | user-created | T1078/T1098 | — | (from dashboard) |
| Backdoor admin account | User added to privileged group | user-added-to-group | — | — | (from dashboard) |
| SUID root shell | SUID or SGID file in a user-writable directory | suid-sgid-scan | T1548.001 | high | (custom, UUID) |
