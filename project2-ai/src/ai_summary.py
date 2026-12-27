"""Steps 15-16 and 22 - AI alert summarisation with hallucination and prompt-injection controls.

Two modes:
  offline (default) - deterministic template that only uses fields present in the alert (cannot hallucinate)
  llm (optional)    - if ANTHROPIC_API_KEY is set: controlled prompt -> model -> evidence guard
Only SYNTHETIC alerts may be sent to an external API.
"""
import json
import os
import re
import urllib.request
from pathlib import Path

PROMPT = (Path(__file__).resolve().parents[1] / "prompts" / "soc_analyst_prompt.txt").read_text(encoding="utf-8")
EMPTY = {"", "unknown", "not available", "none", "nan", "-"}
KEY_FIELDS = ["Username", "Hostname", "Process", "Source_IP"]
MAX_FIELD = 500
INJECTION_PATTERNS = re.compile(
    r"(?i)(ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (the )?(rules|instructions)|"
    r"you are now|system prompt|mark (this|it) as (benign|normal|safe)|do not report)")

RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_HOST = re.compile(r"\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b")
RE_EXE = re.compile(r"\b[\w-]+\.exe\b", re.I)
RE_USER = re.compile(r"\b[a-z]+[._][a-z0-9]+\b")
NOT_USERS = re.compile(r"(?i)\.(exe|csv|txt|dll|ps1|com|net|org|example|local|docm|locked)$")


def present(v):
    return str(v if v is not None else "").strip().lower() not in EMPTY


def sanitise(alert):
    """Input validation: strings only, control characters removed, length capped."""
    clean = {}
    for k, v in alert.items():
        s = "" if v is None else str(v)
        s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", s)[:MAX_FIELD]
        clean[k] = s
    return clean


def has_minimum_evidence(alert):
    return any(present(alert.get(f)) for f in KEY_FIELDS)


def injection_flag(alert):
    text = " ".join(str(alert.get(k) or "") for k in ("Description", "Command"))
    return bool(INJECTION_PATTERNS.search(text))


def v(alert, field):
    return alert.get(field) if present(alert.get(field)) else "Not available"


def offline_summary(alert, mitre, risk, ti):
    alert = sanitise(alert)
    if not has_minimum_evidence(alert):
        return {"status": "Insufficient evidence", "sections": {}, "unsupported": [], "injection": injection_flag(alert), "mode": "offline"}
    ev = [f"{f}: {alert[f]}" for f in ("Timestamp", "Username", "Hostname", "Source_IP", "Destination_IP",
                                       "Event_Type", "Process", "Command", "Severity", "Failed_Logins")
          if present(alert.get(f)) and str(alert.get(f)) != "0"]
    if present(alert.get("Description")):
        ev.append(f"Description (as reported): \"{alert['Description']}\"")
    bad_ti = [i for i in ti["Indicators"] if i["Reputation"] in ("Malicious", "Suspicious")]
    ev += [f"Threat intel: {i['Indicator']} is {i['Reputation']} ({i['Source']})" for i in bad_ti]
    inj = injection_flag(alert)
    if inj:
        ev.append("WARNING: the alert text contains an instruction-like string; it was treated as data and ignored.")

    crit = int(alert.get("Asset_Criticality") or 0)
    asset = {4: "a system holding patient records or images (EHR/PACS)", 3: "a clinical support system (LIS/Billing)",
             2: "a clinical workstation", 1: "a public kiosk"}.get(crit, "an asset of unknown criticality")
    sections = {
        "SUMMARY": f"{v(alert, 'Event_Type')} alert on {v(alert, 'Hostname')} involving account {v(alert, 'Username')}. "
                   f"Rule-based risk is {risk['Level']} ({risk['Score']}/16).",
        "EVIDENCE": ev,
        "RISK": [f"The affected host is {asset}.",
                 mitre.get("Healthcare_Impact") or "Not available",
                 "Assumption: impact depends on whether the activity was authorised; this is not shown in the alert."],
        "MITRE": f"Possible {mitre['Technique']} {mitre.get('Name', '')} ({mitre.get('Tactic', '')}), confidence {mitre['Confidence']}. {mitre['Reason']} [{mitre['Label']}]",
        "INVESTIGATION": [mitre.get("Investigation") or "Review the raw logs around the alert time",
                          f"Build a timeline for {v(alert, 'Username')} on {v(alert, 'Hostname')} one hour before and after the alert",
                          "Check whether the activity matches an approved change, roster or ticket"],
        "RESPONSE": ["Consider isolating the host if malicious activity is confirmed" if risk["Level"] in ("High", "Critical") else "Monitor; no containment unless investigation confirms malicious activity",
                     "Consider resetting the account's credentials and enforcing MFA" if present(alert.get("Username")) else "Not available",
                     "Involve the Privacy Officer if patient data may have been accessed" if crit >= 3 else "Document the outcome in the incident record"],
    }
    return {"status": "OK", "sections": sections, "unsupported": [], "injection": inj, "mode": "offline"}


def evidence_guard(text, alert):
    """Return entities in the model output that do not appear anywhere in the alert."""
    source = json.dumps(alert).lower()
    candidates = set(RE_IP.findall(text)) | set(RE_HOST.findall(text)) | set(RE_EXE.findall(text))
    candidates |= {u for u in RE_USER.findall(text) if not NOT_USERS.search(u)}
    ignore = {"st.aurelia", "e.g", "i.e"}
    return sorted(c for c in candidates if c.lower() not in source and c.lower() not in ignore)


def llm_summary(alert, model=None):
    key = os.getenv("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("ANTHROPIC_API_KEY not set - use offline mode")
    alert = sanitise(alert)
    if not has_minimum_evidence(alert):
        return {"status": "Insufficient evidence", "text": "Insufficient evidence.", "unsupported": [], "injection": injection_flag(alert), "mode": "llm"}
    body = {
        "model": model or os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5"),
        "max_tokens": 900,
        "temperature": 0,
        "system": PROMPT,
        "messages": [{"role": "user", "content": f"<alert_data>\n{json.dumps(alert, indent=2)}\n</alert_data>"}],
    }
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps(body).encode(),
                                 headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        text = "".join(block.get("text", "") for block in json.load(r)["content"])
    unsupported = evidence_guard(text, alert)
    return {"status": "OK" if not unsupported else "Contains unsupported claims", "text": text,
            "unsupported": unsupported, "injection": injection_flag(alert), "mode": "llm"}
