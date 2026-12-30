# 6. Network reconnaissance / port scan (Parrot)

- **Attacker:** Parrot OS (192.168.152.144), nmap 7.95
- **Victim:** Ubuntu `ubuntu-victim` (192.168.152.139), agent 002
- **MITRE ATT&CK:** T1046 Network Service Discovery / TA0007 Discovery

A service/version scan from the second attacker box.

```bash
# on Parrot
nmap -sV 192.168.152.139
# -> only 22/tcp open (OpenSSH 9.6p1); 999 ports conn-refused
```

## Detection (Wazuh)
nmap's version probes handshake with `sshd` then drop, which `auth.log` records
as preauth connection-closed events.

- Finding: `SSH connection closed before authentication - 192.168.152.144`
- Integration: `system-auth` · `event.action: connection-closed` · Level: **low** · 2 hits

> **Lesson:** `nmap -sV` only generated findings for the one **open** service
> (SSH). Closed ports are silently connection-refused and the victim has no
> firewall logging, so the rest of the scan was invisible — enabling `ufw`
> logging would surface the dropped-port probes.

Raw finding: [`../findings/parrot-nmap-recon-finding.json`](../findings/parrot-nmap-recon-finding.json).
Screenshots: `screenshots/13-parrot-nmap-scan.png`,
`screenshots/14-parrot-nmap-ubuntu-authlog.png`,
`screenshots/15-parrot-nmap-recon-findings.png`.
