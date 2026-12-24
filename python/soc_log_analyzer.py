"""St. Aurelia SOC Log Analyzer - Project 1 Python automation.

Reads a security-event CSV (Sentinel KQL Q20 export or the synthetic sample), then:
  1. parses the events
  2. extracts indicators (IPv4 addresses, file hashes, domains)
  3. counts occurrences
  4. categorises each event (category + MITRE tactic) and flags healthcare-critical assets
  5. applies simple correlation rules (brute force, encoded PowerShell, mass file change, honeyfile)
  6. writes report.csv, iocs.csv and summary.txt

Usage:
    python soc_log_analyzer.py ../data/security_events_sample.csv --out ../output
Standard library only.
"""
import argparse
import csv
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

EVENT_MAP = {
    "4624": ("Successful logon", "Initial Access / Valid Accounts"),
    "4625": ("Failed logon", "Credential Access"),
    "4688": ("Process creation", "Execution"),
    "4698": ("Scheduled task created", "Persistence"),
    "4720": ("User account created", "Persistence"),
    "4732": ("Added to local group", "Privilege Escalation"),
    "4663": ("Object access", "Collection / Impact"),
    "4719": ("Audit policy changed", "Defense Evasion"),
    "1102": ("Security log cleared", "Defense Evasion"),
}
PHI_SYSTEMS = ("EHR", "PACS", "LIS", "BILLING")          # hosts that store Protected Health Information
INTERNAL_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")   # hospital LAN ranges (RFC 1918)
DISCOVERY_TOOLS = {"whoami.exe", "net.exe", "net1.exe", "ipconfig.exe", "systeminfo.exe", "nltest.exe"}

RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_HASH = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
RE_DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|example|local|ru|cn|info|xyz)\b")
HASH_TYPE = {32: "MD5", 40: "SHA1", 64: "SHA256"}


def parse_time(value):
    """Accept the date formats produced by Sentinel Logs, Defender Advanced hunting and Excel."""
    value = str(value or "").strip().strip('"').replace("Z", "").replace(" UTC", "")
    if not value:
        return None
    # trim fractional seconds to 6 digits (Sentinel exports 7, Python accepts max 6)
    m = re.match(r"^(.*?\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", value)
    if m:
        value = f"{m.group(1)}.{m.group(2)[:6]}{m.group(3)}"
    formats = ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f",
               "%m/%d/%Y, %I:%M:%S.%f %p", "%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S",
               "%m/%d/%Y %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%b %d, %Y %I:%M:%S %p",
               "%b %d, %Y %I:%M:%S.%f %p", "%Y-%m-%d %H:%M")
    for fmt in formats:
        try:
            return datetime.strptime(value.strip(), fmt)
        except ValueError:
            continue
    return None


def normalise_header(name):
    """'TimeGenerated [UTC]' -> 'TimeGenerated', 'Timestamp' -> 'TimeGenerated', 'DeviceName' -> 'Computer'."""
    name = re.sub(r"\s*\[.*?\]\s*", "", str(name)).strip().strip('"')
    aliases = {"Timestamp": "TimeGenerated", "DeviceName": "Computer", "AccountName": "Account",
               "ProcessCommandLine": "CommandLine", "FileName": "NewProcessName"}
    return aliases.get(name, name)


def is_valid_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def load_events(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        sample = f.read(4096)
        f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.reader(f, dialect)
        header = [normalise_header(h) for h in next(reader, [])]
        rows = [dict(zip(header, r)) for r in reader if r]
    valid = []
    for r in rows:
        r["_time"] = parse_time(r.get("TimeGenerated", ""))
        r["EventID"] = str(r.get("EventID", "")).strip().split(".")[0]
        if r["_time"] is not None:
            valid.append(r)
    if not valid:
        first = rows[0].get("TimeGenerated", "<missing>") if rows else "<file has no data rows>"
        print(f"Columns found : {header}")
        print(f"First time value: {first!r}")
    return valid


def extract_iocs(rows):
    iocs = Counter()
    for r in rows:
        text = " ".join(str(r.get(c, "")) for c in ("IpAddress", "CommandLine", "ObjectName", "NewProcessName"))
        for ip in RE_IP.findall(text):
            if is_valid_ip(ip):
                addr = ipaddress.ip_address(ip)
                internal = any(addr in ipaddress.ip_network(n) for n in INTERNAL_NETS) or addr.is_loopback
                scope = "internal" if internal else "external"
                iocs[("ip", ip, scope)] += 1
        for h in RE_HASH.findall(text):
            iocs[("hash", h.lower(), HASH_TYPE[len(h)])] += 1
        for d in RE_DOMAIN.findall(text):
            iocs[("domain", d.lower(), "")] += 1
    return iocs


def categorise(r):
    cat, tactic = EVENT_MAP.get(r["EventID"], ("Other", "Unmapped"))
    cmd = (r.get("CommandLine") or "").lower()
    proc = (r.get("NewProcessName") or "").lower().split("\\")[-1]
    obj = (r.get("ObjectName") or "")
    flags = []
    if r["EventID"] == "4688" and proc in ("powershell.exe", "pwsh.exe") and re.search(r"\s-e(nc|ncodedcommand)?\s", cmd + " "):
        cat, tactic = "Encoded PowerShell", "Execution (T1059.001)"
        flags.append("ENCODED_POWERSHELL")
    if r["EventID"] == "4688" and proc in DISCOVERY_TOOLS:
        cat, tactic = "Discovery command", "Discovery (T1087/T1082)"
    if "patient_records_export" in obj.lower():
        cat, tactic = "Patient-data honeyfile access", "Collection (T1005)"
        flags.append("HONEYFILE")
    if obj.lower().endswith((".locked", ".stalock")):
        cat, tactic = "Ransomware-like file change", "Impact (T1486)"
    host = (r.get("Computer") or "").upper()
    phi = any(host.startswith(p) for p in PHI_SYSTEMS)
    if phi:
        flags.append("PHI_SYSTEM")
    return cat, tactic, phi, flags


def correlate(rows):
    findings = []
    # Brute force: >=5 failures per account+host within 10 minutes
    fails = defaultdict(list)
    for r in rows:
        if r["EventID"] == "4625":
            fails[(r.get("Account"), r.get("Computer"))].append(r["_time"])
    for (acct, host), times in fails.items():
        times.sort()
        for i in range(len(times)):
            window = [t for t in times[i:] if t - times[i] <= timedelta(minutes=10)]
            if len(window) >= 5:
                findings.append(("HIGH", "Brute force (T1110)", f"{len(window)} failed logons for {acct} on {host} starting {times[i]:%Y-%m-%d %H:%M}"))
                break
    # Mass file change: >=20 ransomware-like object events per host within 5 minutes
    changes = defaultdict(list)
    for r in rows:
        if (r.get("ObjectName") or "").lower().endswith((".locked", ".stalock")):
            changes[r.get("Computer")].append(r["_time"])
    for host, times in changes.items():
        times.sort()
        for i in range(len(times)):
            if len([t for t in times[i:] if t - times[i] <= timedelta(minutes=5)]) >= 20:
                sev = "CRITICAL" if any(host.upper().startswith(p) for p in PHI_SYSTEMS) else "HIGH"
                findings.append((sev, "Mass file encryption (T1486)", f"{len(times)} files renamed on {host} - clinical system at risk"))
                break
    for r in rows:
        if "ENCODED_POWERSHELL" in r["_flags"]:
            findings.append(("HIGH", "Encoded PowerShell (T1059.001)", f"{r.get('Account')} on {r.get('Computer')} at {r['_time']:%H:%M:%S}"))
        if "HONEYFILE" in r["_flags"]:
            findings.append(("HIGH", "Patient-data honeyfile accessed (T1005)", f"{r.get('Account')} on {r.get('Computer')} - possible PHI breach"))
        if r["EventID"] in ("4719", "1102"):
            findings.append(("HIGH", "Logging tampered (T1562.002/T1070.001)", f"{r.get('Account')} on {r.get('Computer')}"))
        if r["EventID"] == "4732":
            findings.append(("HIGH", "Account added to local group (T1098)", f"{r.get('Account')} on {r.get('Computer')}"))
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return sorted(findings, key=lambda f: order[f[0]])


def main():
    ap = argparse.ArgumentParser(description="St. Aurelia SOC log analyzer")
    ap.add_argument("csv", help="security events CSV")
    ap.add_argument("--out", default="output", help="output folder")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    rows = load_events(args.csv)
    if not rows:
        raise SystemExit("No valid events found - check the CSV columns (TimeGenerated, Computer, Account, EventID ...)")

    for r in rows:
        r["_cat"], r["_tactic"], r["_phi"], r["_flags"] = categorise(r)

    with open(out / "report.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["TimeGenerated", "Computer", "Account", "EventID", "Category", "MITRE_Tactic", "PHI_System", "Flags", "Detail"])
        for r in rows:
            detail = r.get("CommandLine") or r.get("ObjectName") or r.get("Activity", "")
            w.writerow([r["TimeGenerated"], r.get("Computer"), r.get("Account"), r["EventID"], r["_cat"],
                        r["_tactic"], "Yes" if r["_phi"] else "No", ";".join(r["_flags"]), detail])

    iocs = extract_iocs(rows)
    with open(out / "iocs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Type", "Indicator", "Note", "Occurrences"])
        for (typ, val, note), n in iocs.most_common():
            w.writerow([typ, val, note, n])

    findings = correlate(rows)
    cats = Counter(r["_cat"] for r in rows)
    hosts = Counter(r.get("Computer") for r in rows if r["_cat"] not in ("Successful logon", "Process creation"))
    span = f"{min(r['_time'] for r in rows):%Y-%m-%d %H:%M} to {max(r['_time'] for r in rows):%Y-%m-%d %H:%M}"

    lines = ["=" * 66, " ST. AURELIA GENERAL HOSPITAL - SOC LOG ANALYSIS REPORT", "=" * 66,
             f" Source file : {args.csv}", f" Events      : {len(rows)}   Period: {span}",
             f" PHI-system events: {sum(r['_phi'] for r in rows)}", "",
             " EVENTS BY CATEGORY"]
    lines += [f"   {c:<34}{n:>6}" for c, n in cats.most_common()]
    lines += ["", " MOST ACTIVE HOSTS (security-relevant events)"]
    lines += [f"   {h:<34}{n:>6}" for h, n in hosts.most_common(5)]
    ext = [(v, n) for (t, v, note), n in iocs.items() if t == "ip" and note == "external"]
    lines += ["", f" INDICATORS: {len(iocs)} unique  (external IPs: {len(ext)})"]
    lines += [f"   {t:<7}{v[:64]:<66}x{n}" for (t, v, note), n in iocs.most_common(8)]
    lines += ["", f" FINDINGS ({len(findings)})"]
    lines += [f"   [{s:<8}] {title}: {detail}" for s, title, detail in findings]
    lines += ["", " Outputs: report.csv, iocs.csv, summary.txt", "=" * 66]
    text = "\n".join(lines)
    (out / "summary.txt").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
