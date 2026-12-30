# 1. SSH brute force

- **Attacker:** Kali (192.168.152.133)
- **Victim:** Ubuntu `ubuntu-victim` (192.168.152.139), agent 002
- **MITRE ATT&CK:** T1110 Brute Force / TA0006 Credential Access

A throwaway test account (`labuser`) was created on the victim, then brute-forced
over SSH with Hydra from Kali.

```bash
# on Kali
hydra -l labuser -P /usr/share/wordlists/rockyou.txt ssh://192.168.152.139
```

## Detection (Wazuh)
Each failed SSH login becomes its own finding in **Threat Hunting → Findings**.

- Finding: `Failed authentication attempt - labuser` and
  `SSH connection closed before authentication - 192.168.152.133`
- Integration: `system-auth` · Level: **low** · 30 hits in the attack window
- Source: `/var/log/auth.log` on the victim

> Wazuh 5.0 ships no frequency/correlation rule, so there is no single combined
> "brute force" alert out of the box — each attempt is one low finding. A
> count-based alerting monitor (many failures from one IP) is listed as future
> work. Screenshot: `screenshots/06-ssh-bruteforce-findings.png`.
