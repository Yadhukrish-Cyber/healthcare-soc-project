"""Project 2 analysis pipeline: one alert in -> ML + TI + MITRE + risk + AI summary out.

Used by app.py and tests/run_evaluation.py.
"""
import sys
from pathlib import Path

import joblib
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ai_summary import has_minimum_evidence, llm_summary, offline_summary, sanitise  # noqa: E402
from features import build_features  # noqa: E402
from mitre_mapper import map_alert  # noqa: E402
from risk_scoring import risk_score  # noqa: E402
from threat_intel import enrich  # noqa: E402

MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "alert_classifier.joblib"
THRESHOLD = 0.5
_FEATURE_CACHE = {}


def _context_features(df):
    """Compute features for a whole dataset once and reuse them (much faster for the dashboard)."""
    key = (id(df), len(df))
    if key not in _FEATURE_CACHE:
        _FEATURE_CACHE.clear()
        _FEATURE_CACHE[key] = build_features(df)
    return _FEATURE_CACHE[key]


def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError("Model not found - run: python src/train_model.py")
    return joblib.load(MODEL_PATH)


def analyse(alert, model, context_df=None, use_llm=False):
    alert = sanitise(dict(alert))
    if context_df is not None and "Alert_ID" in context_df:
        feats_all = _context_features(context_df)
        idx = context_df.index[context_df["Alert_ID"].astype(str) == alert.get("Alert_ID")]
        X = feats_all.loc[idx[:1]] if len(idx) else build_features(pd.DataFrame([alert]), with_context=False)
    else:
        X = build_features(pd.DataFrame([alert]), with_context=False)
    proba = float(model.predict_proba(X)[:, 1][0])
    enough = has_minimum_evidence(alert)
    ti = enrich(alert)
    mitre = map_alert(alert)
    if enough:
        risk = risk_score(alert.get("Severity", ""), alert.get("Asset_Criticality", 0), ti["Overall"], proba)
    else:  # no user, host, process or IP: do not pretend to know the risk
        risk = {"Score": None, "Level": "Not scored", "Breakdown": {}}
    summary = None
    if use_llm:
        try:
            summary = llm_summary(alert)
        except Exception as exc:  # fall back safely; never crash the analyst UI
            summary = {"status": f"LLM unavailable ({type(exc).__name__}) - offline summary shown", "mode": "offline"}
            summary.update({k: val for k, val in offline_summary(alert, mitre, risk, ti).items() if k != "status"})
    else:
        summary = offline_summary(alert, mitre, risk, ti)
    return {
        "Prediction": "Insufficient evidence" if not enough else ("Suspicious" if proba >= THRESHOLD else "Normal"),
        "Probability": round(proba, 3),
        "Risk": risk,
        "MITRE": mitre,
        "ThreatIntel": ti,
        "Summary": summary,
    }


if __name__ == "__main__":
    # Quick command-line demo:  python src/pipeline.py A0042
    import json
    data = pd.read_csv(Path(__file__).resolve().parents[1] / "data" / "security_alerts_clean.csv")
    alert_id = sys.argv[1] if len(sys.argv) > 1 else data[data["Label"] == "Suspicious"].iloc[0]["Alert_ID"]
    row = data[data["Alert_ID"] == alert_id]
    if row.empty:
        raise SystemExit(f"Alert {alert_id} not found")
    result = analyse(row.iloc[0].to_dict(), load_model(), context_df=data)
    print(f"=== ALERT {alert_id} ===")
    print(f"Prediction : {result['Prediction']} (p={result['Probability']})")
    print(f"Risk       : {result['Risk']['Level']} {result['Risk']['Score']}/16  {result['Risk']['Breakdown']}")
    print(f"MITRE      : {result['MITRE']['Technique']} {result['MITRE']['Name']} - {result['MITRE']['Label']}")
    print(f"Threat intel: {result['ThreatIntel']['Overall']}")
    for name, content in result["Summary"].get("sections", {}).items():
        print(f"\n{name}")
        for line in (content if isinstance(content, list) else [content]):
            print(f"  - {line}")
