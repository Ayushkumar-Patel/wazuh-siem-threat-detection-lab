# 5. Rogue local admin (Windows)

- **Host:** Windows 11 Home `windows-victim` (192.168.152.140), local post-foothold action
- **MITRE ATT&CK:** T1136 Create Account / T1098 Account Manipulation (TA0003 / TA0004)

The Windows twin of attack #2: create a local account and add it to the built-in
Administrators group.

```powershell
# admin PowerShell on the Windows victim
net user poc-user 'Str0ng-Passw0rd!' /add
net localgroup Administrators poc-user /add
net localgroup Administrators      # list now includes poc-user
```

## Detection (Wazuh)
Caught out of the box by the `windows` + `normalized-identity` integrations.

- `New user account created` — Event **4720**, `user-created` — level **low**
- `User added to privileged group Administrators` — Event **4732**,
  `user-added-to-group` — level **medium**

Both events share one `SubjectLogonId`, so Wazuh links the account creation and
the privilege grant to a single session. Raw findings:
[`../findings/windows-rogue-admin-findings.json`](../findings/windows-rogue-admin-findings.json).
Screenshots: `screenshots/11-windows-rogue-admin-powershell.png`,
`screenshots/12-windows-rogue-admin-findings.png`.

## Cleanup
```powershell
net localgroup Administrators poc-user /delete
net user poc-user /delete
```
