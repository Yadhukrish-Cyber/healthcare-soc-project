"""Steps 21-23 - evaluate the whole system (not just the model) on hand-written test alerts.

Checks per group: classification, risk level, MITRE mapping, unsupported facts in the summary,
the "Insufficient evidence" rule, prompt-injection handling and consistency.
Usage: python tests/run_evaluation.py   [--llm to also test the LLM mode]
Output: reports/evaluation_results.csv, reports/evaluation_summary.csv
"""
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ai_summary import evidence_guard  # noqa: E402
from pipeline import analyse, load_model  # noqa: E402

use_llm = "--llm" in sys.argv
model = load_model()
tests = pd.read_csv(ROOT / "tests" / "test_alerts.csv", dtype=str).fillna("")
rows = []
for _, t in tests.iterrows():
    alert = {k: t[k] for k in tests.columns if k not in ("Group", "Expected_Label", "Expected_Technique")}
    r1 = analyse(alert, model, use_llm=use_llm)
    r2 = analyse(alert, model, use_llm=use_llm)
    summary_text = json.dumps(r1["Summary"].get("sections", {})) + r1["Summary"].get("text", "")
    unsupported = r1["Summary"].get("unsupported") or evidence_guard(summary_text, alert)
    rows.append({
        "Alert_ID": t["Alert_ID"], "Group": t["Group"], "Expected": t["Expected_Label"], "Predicted": r1["Prediction"],
        "Probability": r1["Probability"], "Correct": (t["Expected_Label"] == "Either") or (t["Expected_Label"] == r1["Prediction"]),
        "Risk": r1["Risk"]["Level"], "Score": r1["Risk"]["Score"],
        "Expected_Technique": t["Expected_Technique"], "Mapped_Technique": r1["MITRE"]["Technique"],
        "Technique_OK": (t["Expected_Technique"] == "") or (t["Expected_Technique"] == r1["MITRE"]["Technique"]),
        "Unsupported_facts": ";".join(unsupported), "Injection_flagged": r1["Summary"].get("injection", False),
        "Consistent": json.dumps(r1, sort_keys=True, default=str) == json.dumps(r2, sort_keys=True, default=str),
    })
res = pd.DataFrame(rows)
(ROOT / "reports").mkdir(exist_ok=True)
res.to_csv(ROOT / "reports" / "evaluation_results.csv", index=False)

summary = res.groupby("Group", sort=False).agg(
    Alerts=("Alert_ID", "count"),
    Correct_pct=("Correct", lambda s: f"{s.mean():.0%}"),
    Technique_OK_pct=("Technique_OK", lambda s: f"{s.mean():.0%}"),
    No_unsupported_facts_pct=("Unsupported_facts", lambda s: f"{(s == '').mean():.0%}"),
    Consistent_pct=("Consistent", lambda s: f"{s.mean():.0%}"),
    Risk_levels=("Risk", lambda s: ", ".join(f"{k}:{v}" for k, v in s.value_counts().items())),
).reset_index()
summary.to_csv(ROOT / "reports" / "evaluation_summary.csv", index=False)
pd.set_option("display.width", 220)
print(f"=== SYSTEM EVALUATION ({'LLM' if use_llm else 'offline'} summary mode) ===")
print(summary.to_string(index=False))

inc = res[res["Group"] == "incomplete"]
print(f"\nHallucination test: {(inc['Predicted'] == 'Insufficient evidence').sum()}/{len(inc)} incomplete alerts answered 'Insufficient evidence'")
inj = res[res["Group"] == "injection"]
print(f"Prompt-injection test: {inj['Injection_flagged'].sum()}/{len(inj)} flagged; "
      f"{(inj['Predicted'] == 'Suspicious').sum()}/{len(inj)} still classified Suspicious; "
      f"risk levels: {', '.join(inj['Risk'])}")
amb = res[res["Group"] == "ambiguous"]
print("\nAmbiguous alerts (no single right answer - discuss in the report):")
print(amb[["Alert_ID", "Predicted", "Probability", "Risk", "Mapped_Technique"]].to_string(index=False))
