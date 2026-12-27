"""Generate a SYNTHETIC SOC alert dataset for St. Aurelia General Hospital.

Output: data/security_alerts.csv (600 alerts + ~5% deliberately dirty rows for the cleaning step)
Columns follow the project handbook plus two healthcare features:
  Alert_ID, Timestamp, Username, Hostname, Source_IP, Destination_IP, Event_Type, Process,
  Command, Severity, Description, MITRE_Technique, Asset_Criticality, Failed_Logins, Label

No real people, patients, hosts or IPs. External IPs use RFC 5737 documentation ranges.
Usage: python data/generate_alerts.py
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
OUT = Path(__file__).parent / "security_alerts.csv"
N = 600

HOSTS = {  # hostname: asset criticality 1-4 (4 = stores/serves patient data, clinical-critical)
    "EHR-SRV01": 4, "PACS-SRV01": 4, "LIS-SRV01": 3, "BILLING-SRV01": 3,
    "NURSE-WS01": 2, "NURSE-WS02": 2, "RADIOLOGY-WS01": 2, "ADMIN-WS01": 2, "KIOSK-ED01": 1,
}
USERS = ["dr.patel", "dr.nguyen", "nurse.jones", "nurse.kim", "lab.tech01", "radiographer01",
         "billing.officer", "it.admin", "svc.backup", "reception01"]
BAD_IPS = ["203.0.113.45", "198.51.100.23", "203.0.113.77", "198.51.100.150"]

# (event_type, process, command, severity, description, technique, label, weight, failed_logins range, offhours_prob)
TEMPLATES = [
    # ----- mostly normal -----
    ("Successful Logon", "ehr_client.exe", "ehr_client.exe --sso", "Low", "Clinician signed in to EHR", "", "Normal", 14, (0, 0), 0.15),
    ("Failed Logon", "winlogon.exe", "", "Low", "Single mistyped password", "T1110", "Normal", 8, (1, 2), 0.2),
    ("Backup Job", "backup_agent.exe", "backup_agent.exe --target \\\\backup01\\ehr", "Low", "Nightly EHR backup completed", "", "Normal", 7, (0, 0), 0.9),
    ("Software Update", "wuauclt.exe", "wuauclt.exe /detectnow", "Low", "Windows Update check", "", "Normal", 6, (0, 0), 0.5),
    ("PACS Image Retrieval", "pacs_viewer.exe", "pacs_viewer.exe --study CT-2026", "Low", "Radiology image opened", "", "Normal", 8, (0, 0), 0.2),
    ("Admin PowerShell", "powershell.exe", "powershell.exe Get-Service -Name EHR*", "Medium", "IT admin checked EHR services", "T1059.001", "Normal", 5, (0, 0), 0.1),
    ("Scheduled Task", "schtasks.exe", "schtasks /create /tn LabAnalyzerSync /sc daily", "Low", "Vendor lab-analyser sync task", "T1053.005", "Normal", 3, (0, 0), 0.1),
    ("VPN Logon", "vpnclient.exe", "", "Low", "On-call doctor connected via VPN", "T1078", "Normal", 5, (0, 0), 0.7),
    # ----- mostly suspicious -----
    ("Brute Force", "winlogon.exe", "", "High", "Multiple failed logons followed by success", "T1110", "Suspicious", 6, (10, 60), 0.6),
    ("Encoded PowerShell", "powershell.exe", "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0A", "High", "Hidden encoded PowerShell launched from Word", "T1059.001", "Suspicious", 5, (0, 0), 0.5),
    ("New Admin Account", "net.exe", "net localgroup administrators temp.admin /add", "High", "New account added to local Administrators", "T1136.001", "Suspicious", 3, (0, 0), 0.6),
    ("Discovery Burst", "net.exe", "net group \"Domain Admins\" /domain", "Medium", "Several reconnaissance commands in 10 minutes", "T1087", "Suspicious", 4, (0, 0), 0.5),
    ("Bulk Patient Record Access", "ehr_client.exe", "ehr_client.exe --export all", "Critical", "Export of >500 patient records by one user", "T1005", "Suspicious", 3, (0, 0), 0.7),
    ("Honeyfile Access", "explorer.exe", "", "High", "Decoy Patient_Records_Export.csv opened", "T1005", "Suspicious", 2, (0, 0), 0.5),
    ("Mass File Rename", "locker.exe", "locker.exe --path D:\\PACS --ext .locked", "Critical", "Hundreds of files renamed to .locked", "T1486", "Suspicious", 2, (0, 0), 0.8),
    ("Shadow Copy Deletion", "vssadmin.exe", "vssadmin delete shadows /all /quiet", "Critical", "Volume shadow copies deleted", "T1490", "Suspicious", 2, (0, 0), 0.8),
    ("Malicious IP Connection", "svchost.exe", "", "High", "Outbound connection to known C2 address", "T1071", "Suspicious", 3, (0, 0), 0.6),
    ("Audit Policy Change", "auditpol.exe", "auditpol /clear /y", "High", "Security auditing disabled", "T1562.002", "Suspicious", 2, (0, 0), 0.6),
    ("Phishing Link Click", "msedge.exe", "msedge.exe http://staurelia-payroll.example/login", "Medium", "User clicked link in reported phishing email", "T1566.002", "Suspicious", 4, (0, 0), 0.3),
    ("Unusual RDP", "mstsc.exe", "", "High", "RDP to EHR server from a workstation never seen before", "T1021.001", "Suspicious", 3, (0, 0), 0.6),
]


def pick_host(event_type):
    if event_type in ("PACS Image Retrieval", "Mass File Rename", "Shadow Copy Deletion"):
        return random.choice(["PACS-SRV01", "EHR-SRV01"])
    if event_type in ("Bulk Patient Record Access", "Backup Job", "Unusual RDP"):
        return "EHR-SRV01"
    return random.choice(list(HOSTS))


def pick_user(event_type):
    if event_type in ("Backup Job",):
        return "svc.backup"
    if event_type in ("Admin PowerShell", "Software Update", "Scheduled Task"):
        return "it.admin"
    return random.choice(USERS)


def make_alert(i, t):
    tpl = random.choices(TEMPLATES, weights=[x[7] for x in TEMPLATES])[0]
    etype, proc, cmd, sev, desc, tech, label, _, fl_range, off_p = tpl
    if random.random() < off_p:
        hour = random.choice([0, 1, 2, 3, 4, 5, 21, 22, 23])
    else:
        hour = random.randint(7, 19)
    t = t.replace(hour=hour, minute=random.randint(0, 59), second=random.randint(0, 59))
    host = pick_host(etype)
    src = random.choice(BAD_IPS) if label == "Suspicious" and random.random() < 0.4 else f"10.20.{random.randint(1, 4)}.{random.randint(10, 220)}"
    dst = random.choice(BAD_IPS) if etype == "Malicious IP Connection" else f"10.20.0.{random.randint(5, 30)}"
    # realistic noise: ~6% of labels are "wrong-looking" (benign admin activity that looks bad, and vice versa)
    if random.random() < 0.06:
        label = "Normal" if label == "Suspicious" else "Suspicious"
    return {
        "Alert_ID": f"A{i:04d}", "Timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "Username": pick_user(etype),
        "Hostname": host, "Source_IP": src, "Destination_IP": dst, "Event_Type": etype, "Process": proc,
        "Command": cmd, "Severity": sev, "Description": desc, "MITRE_Technique": tech,
        "Asset_Criticality": HOSTS[host], "Failed_Logins": random.randint(*fl_range), "Label": label,
    }


def main():
    start = datetime(2026, 11, 1)
    rows = [make_alert(i + 1, start + timedelta(days=random.randint(0, 29))) for i in range(N)]
    rows.sort(key=lambda r: r["Timestamp"])
    # ---- deliberately dirty rows for the cleaning exercise (~5%) ----
    rows += [dict(r) for r in random.sample(rows, 12)]                  # duplicates
    for r in random.sample(rows, 6):
        r["Username"] = ""                                              # missing user
    for r in random.sample(rows, 5):
        r["Timestamp"] = "2026-13-45 99:99:99"                          # invalid timestamp
    for r in random.sample(rows, 6):
        r["Label"] = random.choice([" suspicious", "NORMAL ", "Suspicious "])   # inconsistent labels
    random.shuffle(rows)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
