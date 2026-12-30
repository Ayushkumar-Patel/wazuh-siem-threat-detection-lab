# 2. Backdoor sudo account (Ubuntu)

- **Host:** Ubuntu `ubuntu-victim` (192.168.152.139), local post-foothold action
- **MITRE ATT&CK:** T1136 Create Account / T1098 Account Manipulation (TA0003 / TA0004)

A classic persistence move: create a local account and add it to the `sudo` group.

```bash
# on the Ubuntu victim
sudo useradd -m -s /bin/bash backdoor-admin
sudo usermod -aG sudo backdoor-admin
id backdoor-admin        # ends with 27(sudo)
```

## Detection (Wazuh)
Caught out of the box by the `system-auth` + `normalized-identity` integrations —
no custom rule needed.

- `New user account created` — `event.action: user-created` — level **low**
- `User added to privileged group sudo` — `event.action: user-added-to-group` — level **medium**

Screenshot: `screenshots/07-privesc-backdoor-account-findings.png`.

## Cleanup
```bash
sudo userdel -r backdoor-admin
```
