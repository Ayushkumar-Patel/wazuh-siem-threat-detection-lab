# 3. SUID root shell in /tmp (Ubuntu) — custom detection rule

- **Host:** Ubuntu `ubuntu-victim` (192.168.152.139), local post-foothold action
- **MITRE ATT&CK:** T1548.001 Abuse Elevation Control: Setuid/Setgid (TA0004)

An attacker with root copies a shell into a world-writable directory and sets the
SUID bit, so any local user running it gets a root shell.

```bash
# on the Ubuntu victim
sudo cp /bin/bash /tmp/.poc-bash
sudo chmod u+s /tmp/.poc-bash
ls -l /tmp/.poc-bash     # -rwsr-xr-x root
```

## Detection (Wazuh) — the custom "create a detection rule" deliverable
Wazuh has no stock rule for this, so one was built end to end:

1. Agent command scans user-writable dirs for SUID/SGID files every interval
   (`find /tmp /var/tmp /dev/shm /home -type f -perm /6000`).
2. A custom **decoder** parses each result line.
3. A custom **rule** raises a **high**-severity finding, mapped to T1548.001.
4. Promoted Draft → Test → Custom, with a `suid_monitoring_detector`.

Result: `SUID or SGID file in a user-writable directory - /tmp/.poc-bash`, level
**high**. Full YAML in [`../walkthroughs/privilege-escalation-walkthrough.md`](../walkthroughs/privilege-escalation-walkthrough.md);
raw finding in [`../findings/suid-finding.json`](../findings/suid-finding.json).
Screenshot: `screenshots/08-privesc-suid-custom-rule-finding.png`.

## Cleanup
```bash
sudo rm -f /tmp/.poc-bash
```
Remove the `<localfile>` block from `ossec.conf`, restart the agent, and delete
the detector / rule / decoder.
