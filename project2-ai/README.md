# AI-assisted Cyber Threat Detection for a Hospital SOC (Project 2)

Research question: can AI help a SOC analyst prioritise, classify and explain security alerts
in a hospital, without replacing the analyst and without inventing evidence?

All data is synthetic (fictional St. Aurelia General Hospital). No real patient, employee or company data.

## Run it (Windows PowerShell, inside this folder)
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python data\generate_alerts.py        # 1. create dataset
python src\prepare_data.py            # 2. clean + charts (reports\figures)
python src\train_model.py             # 3. train + evaluate 3 models
python src\pipeline.py                # 4. analyse one alert in the terminal
python tests\make_test_alerts.py      # 5. build the test set
python tests\run_evaluation.py        # 6. system evaluation + hallucination + injection tests
python tests\test_controls.py         # 7. unit tests of the safety controls
streamlit run app.py                  # 8. dashboard at http://localhost:8501
```
macOS/Linux: `source .venv/bin/activate` and `/` instead of `\`.

## Structure
- `data/` dataset generator and CSVs
- `src/features.py` feature engineering (no raw identifiers)
- `src/train_model.py` Logistic Regression, Decision Tree, Random Forest; precision/recall/F1/confusion matrix
- `src/mitre_mapper.py` + `mitre/mitre_knowledge.csv` ATT&CK recommendation (analyst confirms)
- `src/risk_scoring.py` transparent 0-16 score (Severity + Asset criticality + Threat intel + Confidence)
- `src/threat_intel.py` + `threat-intel/local_ioc_feed.csv` enrichment (optional AbuseIPDB)
- `src/ai_summary.py` + `prompts/` structured summary, evidence guard, prompt-injection check
- `app.py` Streamlit analyst dashboard
- `tests/` test set, system evaluation, control unit tests
- `documentation/security_test_checklist.md`
