"""Steps 13-14 - map an alert to a MITRE ATT&CK technique (a RECOMMENDATION, not attribution)."""
from functools import lru_cache
from pathlib import Path

import pandas as pd

KB_PATH = Path(__file__).resolve().parents[1] / "mitre" / "mitre_knowledge.csv"
DISCLAIMER = "Recommendation - analyst to confirm"


@lru_cache(maxsize=1)
def knowledge():
    return pd.read_csv(KB_PATH).fillna("")


def _row(tid):
    kb = knowledge()
    hit = kb[kb["Technique_ID"] == tid]
    return None if hit.empty else hit.iloc[0]


def map_alert(alert):
    """Return technique, tactic, confidence, reason, plus knowledge-base guidance."""
    given = str(alert.get("MITRE_Technique") or "").strip()
    if given and _row(given) is not None:
        r = _row(given)
        return _result(r, "High", f"The alert source already tagged it as {given}; knowledge base confirms the tactic.")
    text = " ".join(str(alert.get(k) or "") for k in ("Event_Type", "Process", "Command", "Description")).lower()
    if int(alert.get("Failed_Logins") or 0) >= 5:
        text += " failed_logins"
    best, best_hits = None, []
    for _, r in knowledge().iterrows():
        hits = [k for k in r["Keywords"].split("|") if k and k in text]
        if len(hits) > len(best_hits):
            best, best_hits = r, hits
    if best is None:
        return {"Technique": "Not determined", "Name": "", "Tactic": "", "Confidence": "None",
                "Reason": "No observed field matches a known technique.", "Investigation": "", "Healthcare_Impact": "",
                "Label": DISCLAIMER}
    conf = "Medium" if len(best_hits) >= 2 else "Low"
    return _result(best, conf, f"Observed keyword(s): {', '.join(best_hits)}.")


def _result(r, conf, reason):
    return {"Technique": r["Technique_ID"], "Name": r["Technique_Name"], "Tactic": r["Tactic"], "Confidence": conf,
            "Reason": reason, "Investigation": r["Recommended_Investigation"],
            "Healthcare_Impact": r["Healthcare_Impact"], "Label": DISCLAIMER}
