# Threat Hunting & Incident Response with a SIEM (Wazuh 5.0)

A home security-monitoring lab built on **Wazuh 5.0**, an open-source SIEM/XDR
platform, to detect, investigate and document simulated cyberattacks across
Linux and Windows endpoints. The lab runs on VMware virtual machines: a Wazuh
server monitors Ubuntu and Windows 11 victim machines, while Kali Linux and
Parrot OS act as the attackers.

Six attack scenarios were simulated — SSH and SMB brute force, Linux and Windows
privilege escalation / rogue accounts, and network reconnaissance. Wazuh recorded
findings for all six (including one from a **custom detection rule** that was
authored for this project), and every finding is mapped to the relevant
**MITRE ATT&CK** technique. The results are written up in a threat-detection and
incident-response report with dashboard screenshots and a NIST-based incident
response playbook.

> **Scope & ethics:** every machine in this lab is owned by the author and runs
> on an isolated VMware NAT network. All attacks were performed only against
> these lab VMs. Nothing here should be used against systems you do not own or
> are not explicitly authorized to test.

---

## Lab architecture

| VM | Role | OS | IP |
|----|------|----|----|
| **Wazuh** | SIEM server, indexer & dashboard (agent 001) | Amazon Linux 2023 | 192.168.152.141 |
| **Ubuntu** | Victim endpoint (agent 002, `ubuntu-victim`) | Ubuntu 24.04.1 LTS | 192.168.152.139 |
| **Windows** | Victim endpoint (agent 003, `windows-victim`) | Windows 11 Home | 192.168.152.140 |
| **Kali** | Attacker | Kali Linux | 192.168.152.133 |
| **Parrot** | Attacker | Parrot OS | 192.168.152.144 |

- Hypervisor: VMware, all VMs on one NAT segment (`192.168.152.0/24`).
- Both victims run the Wazuh 5.0 agent. Ubuntu forwards `syslog` / `auth.log`;
  Windows forwards the Security/System/Application event channels by default.
- Log sources collected: **Linux syslog & auth logs**, **Windows Event Viewer
  (Security channel)**, and **file integrity monitoring (FIM)** on the Ubuntu host.

---

## Attack scenarios & detections

| # | Scenario | Attacker → Victim | Key log / event | MITRE ATT&CK | Detection |
|---|----------|-------------------|-----------------|--------------|-----------|
| 1 | SSH brute force | Kali → Ubuntu | `auth.log` failed auth | T1110 | Out-of-box findings (`system-auth`) |
| 2 | Backdoor sudo account | Ubuntu (local) | user-created / user-added-to-group | T1136 / T1098 | Out-of-box (`normalized-identity`) |
| 3 | SUID root shell in `/tmp` | Ubuntu (local) | custom `find` scan | T1548.001 | **Custom decoder + rule + detector** |
| 4 | SMB brute force | Kali → Windows | Event **4625** | T1110 | Out-of-box findings (`windows`) |
| 5 | Rogue local admin | Windows (local) | Events **4720 / 4732** | T1136 / T1098 | Out-of-box (`normalized-identity`) |
| 6 | Network reconnaissance | Parrot → Ubuntu | `sshd` preauth connection-closed | T1046 | Out-of-box findings (`system-auth`) |

Plus a **file integrity monitoring** demonstration on the Ubuntu host
(a watched file change surfaced in the FIM dashboard).

### Notable results & lessons
- **Scenario 3** is the custom "create a detection rule" deliverable: an agent
  command scans user-writable directories for SUID/SGID files every interval, a
  custom decoder parses each hit, and a custom rule raises a **high**-severity
  finding mapped to T1548.001. Full YAML is in
  [`walkthroughs/privilege-escalation-walkthrough.md`](walkthroughs/privilege-escalation-walkthrough.md).
- **Scenario 4:** Hydra's SMB module fails against Windows 11 (it negotiates
  SMBv1, which Win11 refuses). **NetExec (`nxc`)** was used instead and produced
  the Event 4625 failures. Details in
  [`walkthroughs/windows-attack-walkthrough.md`](walkthroughs/windows-attack-walkthrough.md).
- **Scenario 6:** `nmap -sV` only generated findings for the one open service
  (SSH), because closed ports are silently refused and the victim has no firewall
  logging — a useful point about visibility gaps.

---

## Repository layout

```
.
├── README.md
├── report/
│   └── Threat-Detection-and-Incident-Response-with-SIEM.docx   # full report + IR playbook
├── screenshots/        # 15 dashboard / terminal captures (Figures 1–15)
├── walkthroughs/
│   ├── privilege-escalation-walkthrough.md   # scenarios 2 & 3, incl. custom rule YAML
│   └── windows-attack-walkthrough.md         # scenarios 4 & 5
└── findings/           # raw Wazuh finding JSON for selected detections
    ├── suid-finding.json
    ├── windows-smb-bruteforce-finding.json
    ├── windows-rogue-admin-findings.json
    └── parrot-nmap-recon-finding.json
```

The report document is the primary deliverable; it embeds all 15 screenshots as
Figures 1–15, a detection-rules summary table, and an incident response playbook
based on **NIST SP 800-61**.

---

## Incident response playbook (summary)

The report follows the NIST five-phase model. In brief, for each finding:

1. **Scope** — identify the agent, source IP, user and timestamp.
2. **Confirm** — verify on the host (`auth.log` / Event Viewer, `id`, `net localgroup`).
3. **Contain** — block the source IP, disable/remove rogue accounts, rotate credentials.
4. **Hunt** — look for related persistence (SSH keys, cron, scheduled tasks, other new accounts).
5. **Recover & document** — restore from known-good, record rule ID → MITRE technique → timeline.

---

## Tools & versions

Wazuh 5.0 · VMware · Ubuntu 24.04 · Windows 11 Home · Kali Linux · Parrot OS ·
Hydra · NetExec (`nxc`) · nmap 7.95 · MITRE ATT&CK.

---

## Status & next steps

Completed: SIEM build, 3 active agents, FIM, and the 6 attack/detection scenarios
above with a custom detection rule, all documented in the report.

Not yet implemented (candidate future work, intentionally **not** claimed above):
a brute-force alerting monitor (count-based threshold rule), automated incident
response / active response, a data-exfiltration simulation, and firewall /
network-device log collection.
