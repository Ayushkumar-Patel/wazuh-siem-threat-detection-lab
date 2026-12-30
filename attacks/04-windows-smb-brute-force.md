# 4. SMB brute force (Windows)

- **Attacker:** Kali (192.168.152.133)
- **Victim:** Windows 11 Home `windows-victim` (192.168.152.140), agent 003
- **MITRE ATT&CK:** T1110 Brute Force / T1078 Valid Accounts

Windows 11 Home can't host RDP, so the brute force used SMB (port 445), which
produces the same Event **4625** failed-logon records.

```bash
# on Kali — enable failed-logon auditing on Windows first:
#   auditpol /set /subcategory:"Logon" /failure:enable
printf "wrong%s\n" 1 2 3 4 5 6 7 8 9 10 > ~/poc-passwords.txt
nxc smb 192.168.152.140 -u poc-attacker -p ~/poc-passwords.txt
```

> **Lesson:** Hydra's SMB module fails on Windows 11 (`invalid reply from target`)
> because it negotiates SMBv1, which Win11 refuses. **NetExec (`nxc`)** works and
> submits the logons. See the field note in
> [`../walkthroughs/windows-attack-walkthrough.md`](../walkthroughs/windows-attack-walkthrough.md).

## Detection (Wazuh)
- Finding: `Logon failed - poc-attacker` — `event.action: authentication-failure`
- Windows Event **4625**, LogonType 3 (network/NTLM), Status 0xc000006d
- Integration: `windows` · Level: **low** · 10 hits · Source IP 192.168.152.133

Raw finding: [`../findings/windows-smb-bruteforce-finding.json`](../findings/windows-smb-bruteforce-finding.json).
Screenshots: `screenshots/09-windows-smb-bruteforce-netexec.png`,
`screenshots/10-windows-smb-bruteforce-findings.png`.

## Cleanup
```bash
rm -f ~/poc-passwords.txt                                   # Kali
auditpol /set /subcategory:"Logon" /failure:disable         # Windows
```
