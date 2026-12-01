# Threat Hunt TH-0X – <short name>

| Step | Content |
|---|---|
| Hypothesis | e.g. "An attacker may use encoded PowerShell on clinical workstations." |
| Why it matters for the hospital | e.g. phishing payloads on nurse workstations can reach the EHR |
| MITRE technique | T1059.001 |
| Data source | SecurityEvent 4688 |
| KQL query | (paste) |
| Time range | last 7 days |
| Evidence | rows found + screenshot name |
| Analysis | what the rows mean, benign or malicious, why |
| Conclusion | Confirmed / Not confirmed / Inconclusive |
| Follow-up | new detection rule? tuning? |

## Suggested hunts
1. Encoded PowerShell on clinical workstations (T1059.001) – library Q10
2. Logons outside shift hours (T1078) – detection D10 query, 30 days
3. New local admin used within 1 hour of creation (T1136.001 + T1078) – join 4720 with 4624 on account name
4. Account/group enumeration before honeyfile access (T1087 → T1005) – Q13 then Q14, same account
5. Non-EHR process reading patient files (T1005) – Q14 grouped by ProcessName
6. Rare parent-child process pairs (T1204) – 4688 summarize count() by ParentProcessName, NewProcessName | where count_ < 3
7. Failed logons from many accounts, one source (password spraying, T1110.003)
8. Scheduled tasks created outside business hours (T1053.005)
9. Audit policy or log changes (T1562.002) – 4719, 1102
10. Mass file changes in shares (T1486) – D08 with a lower threshold
