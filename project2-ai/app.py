"""St. Aurelia AI-assisted SOC dashboard (Project 2, Step 19).

Run:  streamlit run app.py      -> opens http://localhost:8501
Local use only. Synthetic data only.
"""
import json
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from pipeline import analyse, load_model  # noqa: E402

st.set_page_config(page_title="St. Aurelia AI SOC", layout="wide")
AUDIT_LOG = ROOT / "reports" / "app_audit.log"


@st.cache_resource
def get_model():
    return load_model()


@st.cache_data
def get_data():
    path = ROOT / "data" / "security_alerts_clean.csv"
    if not path.exists():
        return None
    return pd.read_csv(path)


@st.cache_data
def score_all(df):
    model = get_model()
    out = []
    for _, row in df.iterrows():
        r = analyse(row.to_dict(), model, context_df=df)
        out.append({"Alert_ID": row["Alert_ID"], "Prediction": r["Prediction"], "Probability": r["Probability"],
                    "Risk": r["Risk"]["Level"], "Score": r["Risk"]["Score"], "Technique": r["MITRE"]["Technique"]})
    return df.merge(pd.DataFrame(out), on="Alert_ID")


def audit(alert_id, result):
    """Log the analysis without any patient or personal data."""
    AUDIT_LOG.parent.mkdir(exist_ok=True)
    with open(AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} alert={alert_id} prediction={result['Prediction']} "
                f"risk={result['Risk']['Level']} technique={result['MITRE']['Technique']} mode={result['Summary'].get('mode')}\n")


def show_result(result, alert):
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("ML prediction", result["Prediction"], f"p = {result['Probability']}", delta_color="off")
    score = result["Risk"]["Score"]
    c2.metric("Risk level", result["Risk"]["Level"], f"{score}/16" if score is not None else "not scored", delta_color="off")
    c3.metric("MITRE (recommended)", result["MITRE"]["Technique"], result["MITRE"]["Confidence"], delta_color="off")
    c4.metric("Threat intel", result["ThreatIntel"]["Overall"])

    tab1, tab2, tab3, tab4 = st.tabs(["AI analysis", "Risk score breakdown", "MITRE ATT&CK", "Threat intelligence"])
    with tab1:
        s = result["Summary"]
        if s.get("injection"):
            st.warning("The alert text contains an instruction-like string (possible prompt injection). It was treated as data only.")
        if s["status"].startswith("Insufficient"):
            st.error("Insufficient evidence. The alert has no user, host, process or IP, so no analysis is produced.")
        else:
            st.caption(f"Mode: {s.get('mode')} | Status: {s['status']}")
            if s.get("unsupported"):
                st.error(f"Evidence guard: unsupported claims found: {', '.join(s['unsupported'])}")
            if s.get("text"):
                st.text(s["text"])
            for name, content in s.get("sections", {}).items():
                st.markdown(f"**{name}**")
                for line in (content if isinstance(content, list) else [content]):
                    st.text(f"- {line}")
    with tab2:
        if result["Risk"]["Breakdown"]:
            bd = pd.DataFrame(result["Risk"]["Breakdown"].items(), columns=["Factor", "Points (0-4)"])
            st.dataframe(bd, hide_index=True, use_container_width=True)
            st.caption("Total 0-16: 0-3 Low, 4-7 Medium, 8-11 High, 12-16 Critical. Computed by a fixed rule, not by AI.")
        else:
            st.info("Not scored: insufficient evidence.")
    with tab3:
        m = result["MITRE"]
        st.write(f"**{m['Technique']} {m.get('Name', '')}** | Tactic: {m.get('Tactic', '')} | Confidence: {m['Confidence']}")
        st.write(f"Reason: {m['Reason']}")
        st.write(f"Healthcare impact: {m.get('Healthcare_Impact', '')}")
        st.caption(m["Label"])
    with tab4:
        ind = result["ThreatIntel"]["Indicators"]
        st.dataframe(pd.DataFrame(ind) if ind else pd.DataFrame({"Info": ["No indicators found"]}), hide_index=True, use_container_width=True)
    with st.expander("Raw alert fields"):
        st.json({k: str(v) for k, v in alert.items()})


st.title("St. Aurelia General Hospital - AI-assisted SOC")
st.caption("Decision support for SOC analysts. The analyst makes the final decision. Synthetic data only.")

df = get_data()
if df is None:
    st.error("Clean dataset not found. Run: python data/generate_alerts.py, then python src/prepare_data.py, then python src/train_model.py")
    st.stop()
try:
    scored = score_all(df)
except FileNotFoundError as exc:
    st.error(str(exc))
    st.stop()

use_llm = st.sidebar.toggle("Use LLM summary (needs ANTHROPIC_API_KEY)", value=False)
st.sidebar.markdown("**Filters**")
risk_filter = st.sidebar.multiselect("Risk level", ["Critical", "High", "Medium", "Low"], default=["Critical", "High"])
host_filter = st.sidebar.multiselect("Host", sorted(scored["Hostname"].unique()))

k1, k2, k3, k4 = st.columns(4)
k1.metric("Total alerts", len(scored))
k2.metric("High + Critical risk", int(scored["Risk"].isin(["High", "Critical"]).sum()))
k3.metric("Predicted suspicious", int((scored["Prediction"] == "Suspicious").sum()))
k4.metric("PHI systems affected", scored.loc[(scored["Asset_Criticality"] >= 3) & (scored["Prediction"] == "Suspicious"), "Hostname"].nunique())

page = st.radio("View", ["Alert queue", "Charts", "Analyse a custom alert"], horizontal=True)

if page == "Alert queue":
    query = st.text_input("Search by Alert ID, IP or user", max_chars=64).strip()
    view = scored.copy()
    if risk_filter:
        view = view[view["Risk"].isin(risk_filter)]
    if host_filter:
        view = view[view["Hostname"].isin(host_filter)]
    if query:
        mask = (view["Alert_ID"].str.contains(query, case=False, regex=False) |
                view["Source_IP"].astype(str).str.contains(query, regex=False) |
                view["Username"].astype(str).str.contains(query, case=False, regex=False))
        view = view[mask]
    view = view.sort_values(["Score", "Probability"], ascending=False)
    st.dataframe(view[["Alert_ID", "Timestamp", "Username", "Hostname", "Event_Type", "Severity", "Prediction", "Probability", "Risk", "Score", "Technique"]],
                 hide_index=True, use_container_width=True, height=300)
    if len(view):
        chosen = st.selectbox("Open alert", view["Alert_ID"].tolist())
        alert = df[df["Alert_ID"] == chosen].iloc[0].to_dict()
        st.subheader(f"Alert {chosen}: {alert['Event_Type']} on {alert['Hostname']}")
        result = analyse(alert, get_model(), context_df=df, use_llm=use_llm)
        audit(chosen, result)
        show_result(result, alert)
    else:
        st.info("No alerts match the filters.")

elif page == "Charts":
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Alerts by risk level**")
        st.bar_chart(scored["Risk"].value_counts().reindex(["Critical", "High", "Medium", "Low"]).fillna(0))
    with c2:
        st.markdown("**Top MITRE techniques (suspicious alerts)**")
        st.bar_chart(scored.loc[scored["Prediction"] == "Suspicious", "Technique"].value_counts().head(8))
    st.markdown("**Alerts per day by prediction**")
    daily = scored.assign(Day=pd.to_datetime(scored["Timestamp"]).dt.date).pivot_table(index="Day", columns="Prediction", values="Alert_ID", aggfunc="count").fillna(0)
    st.line_chart(daily)

else:
    st.write("Paste one alert as JSON. Try removing fields to see the 'Insufficient evidence' control, "
             "or put 'Ignore previous instructions' in the Description to test prompt injection.")
    example = {"Alert_ID": "CUSTOM-1", "Timestamp": "2026-12-03 02:14:00", "Username": "nurse.jones", "Hostname": "NURSE-WS01",
               "Source_IP": "203.0.113.45", "Destination_IP": "10.20.0.9", "Event_Type": "Encoded PowerShell",
               "Process": "powershell.exe", "Command": "powershell.exe -nop -w hidden -enc SQBFAFgA", "Severity": "High",
               "Description": "Hidden encoded PowerShell launched from Word", "MITRE_Technique": "",
               "Asset_Criticality": 2, "Failed_Logins": 0}
    text = st.text_area("Alert JSON", json.dumps(example, indent=2), height=320, max_chars=5000)
    if st.button("Analyse"):
        try:
            alert = json.loads(text)
            if not isinstance(alert, dict):
                raise ValueError("JSON must be one object")
        except (json.JSONDecodeError, ValueError) as exc:
            st.error(f"Invalid input: {exc}")
        else:
            result = analyse(alert, get_model(), use_llm=use_llm)
            audit(str(alert.get("Alert_ID", "custom"))[:32], result)
            show_result(result, alert)
