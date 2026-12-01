# St. Aurelia General Hospital – Detection Catalogue

All rules are Microsoft Sentinel **scheduled query rules** on the `SecurityEvent` table.
Lab settings: run every 5 minutes, look back 1 hour, alert when results > 0, create incidents, group alerts by entity.
Production would use longer intervals and tuned thresholds; say so in the report.
★ = healthcare-specific detection.

Entity mapping for every rule: **Account → Name** = `Account` (or `TargetAccount`), **Host → HostName** = `Computer`, **IP → Address** = `IpAddress` where present.

---

## D01 – Brute force on clinical workstation

| Field | Value |
|---|---|
| Objective | Detect password guessing against hospital staff accounts |
| Data source | SecurityEvent, Event ID 4625 |
| Severity | Medium |
| MITRE | Credential Access – T1110 Brute Force |
| Expected result | nurse.jones with ≥5 failures from the simulation |
| False positives | User who forgot a password after holidays; expired service-account password |
| Investigation | Source IP, logon type, was there a success afterwards (D02)? Is the account clinical or admin? |
| Response | Contact user, reset password, enforce MFA, block source IP if external |

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated),
            SourceIPs = make_set(IpAddress) by TargetAccount, Computer, bin(TimeGenerated, 10m)
| where FailedCount >= 5
| extend Account = TargetAccount
```

## D02 – Brute force followed by successful logon

| Field | Value |
|---|---|
| Objective | Detect a likely successful password attack |
| Data source | SecurityEvent, 4625 + 4624 |
| Severity | High |
| MITRE | Credential Access T1110; Initial Access / Defense Evasion T1078 Valid Accounts |
| Expected result | nurse.jones: 8 failures then success |
| False positives | User finally typing the right password |
| Investigation | What did the account do after logon (Q15 timeline)? Any EHR access? |
| Response | Disable account, force reset, review session, check PHI access |

```kql
let failures = SecurityEvent
    | where EventID == 4625
    | summarize FailedCount = count(), LastFail = max(TimeGenerated) by TargetAccount, Computer
    | where FailedCount >= 5;
SecurityEvent
| where EventID == 4624
| join kind=inner failures on TargetAccount, Computer
| where TimeGenerated between (LastFail .. (LastFail + 30m))
| project TimeGenerated, Account = TargetAccount, Computer, FailedCount, LogonType, IpAddress
```

## D03 – Encoded or obfuscated PowerShell

| Field | Value |
|---|---|
| Objective | Detect hidden PowerShell typical of phishing payloads |
| Data source | SecurityEvent 4688 (command-line auditing enabled) |
| Severity | High |
| MITRE | Execution – T1059.001 PowerShell |
| Expected result | The simulation's encoded "benign" command |
| False positives | Some management tools (SCCM, Intune scripts) use encoded commands |
| Investigation | Decode the command, check parent process (Outlook/Word = phishing), check network activity |
| Response | Isolate host, collect process tree, reset user credentials |

```kql
SecurityEvent
| where EventID == 4688
| where NewProcessName has_any ("powershell.exe", "pwsh.exe")
| where CommandLine has_any ("-enc", "-EncodedCommand", "FromBase64String", "IEX", "Invoke-Expression")
| extend EncodedPart = extract(@"(?i)-e(?:nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})", 1, CommandLine)
| extend Decoded = replace_regex(base64_decode_tostring(EncodedPart), @"\x00", "")
| project TimeGenerated, Account, Computer, CommandLine, Decoded, ParentProcessName
```

## D04 – New account added to local Administrators

| Field | Value |
|---|---|
| Objective | Detect persistence / privilege escalation through new admin accounts |
| Data source | SecurityEvent 4720, 4732 |
| Severity | High |
| MITRE | Persistence T1136.001 Local Account; T1098 Account Manipulation |
| Expected result | temp.admin added to Administrators |
| False positives | IT onboarding (should match a change ticket) |
| Investigation | Who created it, from which session, is there a change request? |
| Response | Disable account, remove from group, review creator account |

```kql
SecurityEvent
| where EventID == 4732
| where TargetAccount has "Administrators"
| project TimeGenerated, Computer, Account = SubjectAccount, AddedMemberSid = MemberSid, MemberName, TargetAccount
```

## D05 – Suspicious scheduled task created

| Field | Value |
|---|---|
| Objective | Detect persistence via scheduled tasks |
| Data source | SecurityEvent 4698 |
| Severity | Medium |
| MITRE | Persistence / Execution – T1053.005 Scheduled Task |
| Expected result | EHR_Backup_Updater |
| False positives | Software updaters, real backup jobs |
| Investigation | Task action (EventData), creator, matches known software? |
| Response | Disable/delete task, analyse the binary it runs |

```kql
SecurityEvent
| where EventID == 4698
| extend TaskName = extract(@"<Data Name=""TaskName"">([^<]+)<", 1, EventData)
| where TaskName !startswith @"\Microsoft\"
| project TimeGenerated, Computer, Account = SubjectAccount, TaskName
```

## D06 – Discovery burst

| Field | Value |
|---|---|
| Objective | Detect an intruder exploring the environment |
| Data source | SecurityEvent 4688 |
| Severity | Medium |
| MITRE | Discovery – T1087 Account Discovery, T1082 System Information Discovery |
| Expected result | whoami, net, ipconfig, systeminfo by the simulating account |
| False positives | IT admins troubleshooting |
| Investigation | Is the account IT? What happened before (logon) and after (data access)? |
| Response | Correlate with D02/D07; escalate if non-IT account |

```kql
SecurityEvent
| where EventID == 4688
| extend Proc = tolower(tostring(split(NewProcessName, "\\")[-1]))
| where Proc in ("whoami.exe", "net.exe", "net1.exe", "ipconfig.exe", "systeminfo.exe", "nltest.exe", "quser.exe")
| summarize Tools = make_set(Proc), ToolCount = dcount(Proc) by Account, Computer, bin(TimeGenerated, 10m)
| where ToolCount >= 4
```

## D07 ★ – Access to patient-data honeyfile

| Field | Value |
|---|---|
| Objective | Detect anyone touching a decoy file that looks like a patient export; no legitimate user should open it |
| Data source | SecurityEvent 4663 (SACL on C:\ClinicalShare\Patient_Records_Export.csv) |
| Severity | High |
| MITRE | Collection – T1005 Data from Local System |
| Expected result | Read by the simulation |
| False positives | Antivirus scans (MsMpEng.exe) – exclude by process |
| Investigation | Which account and process? Was data copied or sent out? |
| Response | Treat as possible PHI breach: contain host, involve Privacy Officer |

```kql
SecurityEvent
| where EventID == 4663
| where ObjectName has "Patient_Records_Export"
| where ProcessName !endswith "MsMpEng.exe"
| project TimeGenerated, Computer, Account, ObjectName, ProcessName, AccessList
```

## D08 ★ – Mass file rename/delete on clinical share (ransomware precursor)

| Field | Value |
|---|---|
| Objective | Detect ransomware-like encryption behaviour early, before PACS/EHR data is lost |
| Data source | SecurityEvent 4663 with DELETE access (rename = delete of old name) |
| Severity | Critical |
| MITRE | Impact – T1486 Data Encrypted for Impact |
| Expected result | 40 dummy PACS_report files renamed to .locked |
| False positives | Bulk archive jobs, software installs |
| Investigation | Process responsible, file extensions created, ransom note present? |
| Response | Isolate host immediately, protect backups, activate hospital downtime procedures |

```kql
SecurityEvent
| where EventID == 4663
| where AccessList has "%%1537" or AccessMask == "0x10000"     // DELETE
| summarize Files = dcount(ObjectName), Sample = make_set(ObjectName, 5)
    by Account, Computer, ProcessName, bin(TimeGenerated, 5m)
| where Files >= 20
```

## D09 – Audit policy tampering

| Field | Value |
|---|---|
| Objective | Detect attempts to blind the SOC |
| Data source | SecurityEvent 4719 |
| Severity | High |
| MITRE | Defense Evasion – T1562.002 Disable Windows Event Logging |
| Expected result | Logon failure auditing disabled by the simulation |
| False positives | Group Policy refresh by IT |
| Investigation | Who changed it, which subcategory, was it restored? |
| Response | Restore policy, investigate account |

```kql
SecurityEvent
| where EventID == 4719
| project TimeGenerated, Computer, Account = SubjectAccount, Activity, SubcategoryGuid, AuditPolicyChanges
```

## D10 ★ – After-hours interactive logon to clinical workstation

| Field | Value |
|---|---|
| Objective | Flag logons outside ward shift hours for non-24/7 departments |
| Data source | SecurityEvent 4624, LogonType 2 (local) or 10 (RDP) |
| Severity | Low |
| MITRE | T1078 Valid Accounts |
| Expected result | Your own evening RDP sessions (good example of a false positive!) |
| False positives | Night-shift staff, on-call doctors – use a watchlist of 24/7 staff |
| Investigation | Compare with roster, location, device |
| Response | Confirm with manager; escalate if no roster match |

```kql
SecurityEvent
| where EventID == 4624 and LogonType in (2, 10)
| where Account !endswith "$"
| extend HourUTC = hourofday(TimeGenerated)
| where HourUTC < 6 or HourUTC >= 20     // adjust to local shift times
| project TimeGenerated, Account, Computer, LogonType, IpAddress, HourUTC
```
