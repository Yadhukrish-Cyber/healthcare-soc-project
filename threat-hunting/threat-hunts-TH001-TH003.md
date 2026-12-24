# Threat hunts TH-001 to TH-003 – St. Aurelia General Hospital SOC lab

Analyst: Yadhu P · Date: 24 December 2026 · Data source: Microsoft Sentinel (`SecurityEvent`), queried in Microsoft Defender Advanced hunting · Synthetic lab data only.

Threat hunting complements the analytics rules. The analyst starts from a hypothesis about attacker behaviour, tests it with KQL, and records the outcome, even when nothing is found.

| Hunt | Hypothesis | MITRE | Result |
|---|---|---|---|
| TH-001 | The backdoor account was used soon after creation | T1136.001 → T1078 | Not confirmed for temp.admin |
| TH-002 | Reconnaissance preceded access to patient data | T1087 / T1082 → T1005 | Confirmed (after refining the query) |
| TH-003 | Logons occur outside clinical shift hours | T1078 | Benign: built-in Windows accounts only |

---

## TH-001 – Was the new admin account used?

| Step | Content |
|---|---|
| Hypothesis | After creating a local account, the attacker logged on with it within 1 hour. |
| Why it matters for the hospital | A backdoor admin account on a clinical workstation gives an attacker durable access to systems that reach the EHR. |
| MITRE technique | T1136.001 Create Local Account → T1078 Valid Accounts |
| Data source | SecurityEvent, Event 4720 (account created) joined with Event 4624 (successful logon) |
| Time range | Last 3 days |
| Evidence | 1 result: **nurse.jones**, created 23 Dec 2026 09:04 (Paris) and logged on at 09:04:43 (network logon, type 3) on NURSE-WS01. **No result for temp.admin.** Screenshot 26a-hunt1.png. |
| Analysis | The nurse.jones logon is the successful brute-force logon already detected by STA-D01 (the simulation created the account and then guessed its password). temp.admin was created and added to Administrators, but never used to log on. |
| Conclusion | **Not confirmed** for the backdoor account. The persistence mechanism existed but was not exercised. |
| Follow-up | Keep STA-D04 (new local admin). Consider a rule for "first logon of a recently created privileged account". |

```kql
let created = SecurityEvent
    | where TimeGenerated > ago(3d) and EventID == 4720
    | project CreatedTime = TimeGenerated, NewUser = tostring(TargetUserName), Computer;
SecurityEvent
| where TimeGenerated > ago(3d) and EventID == 4624
| extend LoggedOnUser = tostring(TargetUserName)
| join kind=inner created on $left.LoggedOnUser == $right.NewUser, Computer
| where TimeGenerated between (CreatedTime .. CreatedTime + 1h)
| project CreatedTime, LogonTime = TimeGenerated, NewUser, Computer, LogonType
```

---

## TH-002 – Did reconnaissance precede access to patient data?

| Step | Content |
|---|---|
| Hypothesis | Before reading patient data, the attacker explored the workstation with discovery commands. |
| Why it matters for the hospital | Linking discovery to data access separates a targeted data theft from routine activity, and supports the decision to treat the event as a possible PHI breach. |
| MITRE technique | T1087 Account Discovery / T1082 System Information Discovery → T1005 Data from Local System |
| Data source | SecurityEvent, Event 4688 (process creation) and Event 4663 (access to Patient_Records_Export.csv) |
| Time range | Last 3 days |

**First attempt: a false lead.** The first query compared the *earliest* discovery command ever seen with the *first* honeyfile access. It returned NURSE-WS01 with ReconTime 22 Dec 2026 16:58, FileAccess 23 Dec 2026 09:11:49 and **973 minutes** between them (screenshot 26-threat-hunting.png). A gap of 16 hours does not show an attack sequence: the early "recon" event was background activity, such as Azure agents or Windows itself running net.exe or ipconfig.exe, not the attacker.

**Refined query.** The hunt was refined to look only at discovery commands in the **30 minutes before each access** to the patient file.

```kql
let access = SecurityEvent
    | where TimeGenerated > ago(3d) and EventID == 4663 and ObjectName has "Patient_Records_Export"
    | project FileAccess = TimeGenerated, Computer;
SecurityEvent
| where TimeGenerated > ago(3d) and EventID == 4688
| where NewProcessName has_any ("whoami.exe","net.exe","ipconfig.exe","systeminfo.exe")
| project ReconTime = TimeGenerated, Computer, ReconProcess = tostring(split(NewProcessName, "\\")[-1])
| join kind=inner access on Computer
| where ReconTime between ((FileAccess - 30m) .. FileAccess)
| summarize ReconTools = make_set(ReconProcess), FirstRecon = min(ReconTime) by FileAccess, Computer
| extend MinutesBefore = datetime_diff('minute', FileAccess, FirstRecon)
| sort by FileAccess asc
```

| Step | Content |
|---|---|
| Evidence (refined) | 3 accesses to the patient file on NURSE-WS01 (times in Paris, 23 Dec 2026), each preceded by systeminfo, ipconfig, whoami and net activity: access at 09:11 → first recon 09:04:20 (**7 min before**); access at 09:15 → first recon 09:04:20 (**11 min before**); access at 10:57 → first recon 10:54:32 (**3 min before**). The first recon timestamp includes net.exe from the password-guessing stage (net use), which belongs to the same attack chain. Screenshot 26c-hunt2-refined.png. |
| Analysis | In every simulation run, the discovery commands were executed a few minutes before the patient file was read, on the same host. This is the typical "explore, then collect" sequence. |
| Conclusion | **Confirmed.** Discovery was followed by collection of (fictional) patient data on NURSE-WS01. |
| Lesson learned | A hunt query must use a **time window** around the event of interest. Comparing the earliest events without a window produced a misleading 973-minute result. |
| Follow-up | Candidate correlation rule: "discovery burst followed by honeyfile access within 30 minutes" (High severity). |

---

## TH-003 – Are there logons outside clinical shift hours?

| Step | Content |
|---|---|
| Hypothesis | A compromised account is used at night, outside normal ward shift hours (before 06:00 or after 20:00 UTC). |
| Why it matters for the hospital | Logons at unusual hours on a clinical workstation can indicate stolen credentials. Hospitals run 24/7, however, so night activity must be compared with the roster. |
| MITRE technique | T1078 Valid Accounts |
| Data source | SecurityEvent, Event 4624 with logon types 2 (interactive), 3 (network) and 10 (RDP), excluding computer accounts ending in "$" |
| Time range | Last 7 days |
| Evidence | 3 results, all **logon type 2**: two **Font Driver Host** accounts (UMFD-0 / UMFD-1, 5 logons each) and **Window Manager** (DWM-1, 10 logons), between 17 Dec 2026 23:47 and 23 Dec 2026 02:04. No human user account appears. Screenshot 26b-hunt3.png. |
| Analysis | Font Driver Host and Window Manager are built-in Windows virtual accounts that log on every time the machine starts. Their times match the moments the lab VM was started late in the evening. They are not people. |
| Conclusion | **Benign.** No human logons outside shift hours were found. |
| Follow-up | Tune the query to exclude built-in accounts: add `\| where TargetAccount !startswith "Font Driver Host" and TargetAccount !startswith "Window Manager"`. In production, compare the remaining results with the staff roster and the on-call list before escalating. |

```kql
SecurityEvent
| where TimeGenerated > ago(7d) and EventID == 4624 and LogonType in (2, 3, 10)
| where Account !endswith "$"
| extend HourUTC = hourofday(TimeGenerated)
| where HourUTC < 6 or HourUTC >= 20
| summarize Logons = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by TargetAccount, LogonType
```

---

## Summary

Three hypotheses were tested: one was confirmed, one was not confirmed, and one turned out to be benign. Two hunts produced useful lessons. TH-002 showed that hunting queries need a time window around the event of interest, and TH-003 showed that built-in Windows accounts must be filtered out before night logons can be judged. Both findings feed back into detection engineering as candidate rules and query tuning.
