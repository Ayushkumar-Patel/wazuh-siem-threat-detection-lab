# Attacks

Six attack scenarios run in the lab, each against machines owned by the author on
an isolated VMware NAT network. For every attack: the exact command, the attacker
and victim, the log/event it produced, the MITRE ATT&CK technique, and the Wazuh
detection. Detailed step-by-step write-ups are in
[`../walkthroughs/`](../walkthroughs/); raw finding JSON is in
[`../findings/`](../findings/); dashboard captures are in
[`../screenshots/`](../screenshots/).

> **Authorized testing only.** These techniques target the author's own lab VMs.
> Do not use them against systems you do not own or are not authorized to test.

| # | Attack | File |
|---|--------|------|
| 1 | SSH brute force (Kali → Ubuntu) | [01-ssh-brute-force.md](01-ssh-brute-force.md) |
| 2 | Backdoor sudo account (Ubuntu, local) | [02-ubuntu-backdoor-sudo-account.md](02-ubuntu-backdoor-sudo-account.md) |
| 3 | SUID root shell (Ubuntu, local) | [03-ubuntu-suid-root-shell.md](03-ubuntu-suid-root-shell.md) |
| 4 | SMB brute force (Kali → Windows) | [04-windows-smb-brute-force.md](04-windows-smb-brute-force.md) |
| 5 | Rogue local admin (Windows, local) | [05-windows-rogue-local-admin.md](05-windows-rogue-local-admin.md) |
| 6 | Network recon / port scan (Parrot → Ubuntu) | [06-parrot-nmap-recon.md](06-parrot-nmap-recon.md) |

Lab IPs: Wazuh 192.168.152.141 · Ubuntu 192.168.152.139 · Windows 192.168.152.140 ·
Kali 192.168.152.133 · Parrot 192.168.152.144.
