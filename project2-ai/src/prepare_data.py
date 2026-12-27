"""Step 3 - clean and explore the alert dataset.

Input : data/security_alerts.csv
Output: data/security_alerts_clean.csv, reports/cleaning_log.csv, reports/figures/*.png
Usage : python src/prepare_data.py
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "security_alerts.csv"
CLEAN = ROOT / "data" / "security_alerts_clean.csv"
FIG = ROOT / "reports" / "figures"
FIG.mkdir(parents=True, exist_ok=True)
COLOR = "#2f6db5"


def clean(df):
    log = []

    def note(step, before, after, why):
        log.append({"Step": step, "Rows before": before, "Rows after": after, "Removed/fixed": before - after if before != after else "fixed in place", "Reason": why})

    n = len(df)
    df = df.drop_duplicates()
    note("Remove duplicate alerts", n, len(df), "Same alert exported twice would double-count")

    n = len(df)
    df = df.copy()
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    df = df.dropna(subset=["Timestamp"])
    note("Remove invalid timestamps", n, len(df), "Time is needed for ordering and off-hours features")

    n_missing = int((df["Username"].isna() | (df["Username"].astype(str).str.strip() == "")).sum())
    df["Username"] = df["Username"].fillna("").astype(str).str.strip().replace("", "Unknown")
    note(f"Fill {n_missing} empty usernames with 'Unknown'", len(df), len(df), "Keep the alert; missing user is itself useful information")

    for c in ["Command", "MITRE_Technique", "Description"]:
        df[c] = df[c].fillna("")

    bad = int((~df["Label"].isin(["Normal", "Suspicious"])).sum())
    df["Label"] = df["Label"].astype(str).str.strip().str.capitalize()
    note(f"Standardise {bad} inconsistent labels", len(df), len(df), "e.g. ' suspicious' and 'NORMAL ' -> Suspicious / Normal")

    n = len(df)
    df = df[df["Label"].isin(["Normal", "Suspicious"])]
    note("Drop rows with unknown label", n, len(df), "Supervised learning needs a valid label")

    df["Asset_Criticality"] = pd.to_numeric(df["Asset_Criticality"], errors="coerce").fillna(2).astype(int)
    df["Failed_Logins"] = pd.to_numeric(df["Failed_Logins"], errors="coerce").fillna(0).astype(int)
    note("Enforce numeric types", len(df), len(df), "Asset_Criticality and Failed_Logins as integers")
    return df.sort_values("Timestamp").reset_index(drop=True), pd.DataFrame(log)


def barh(series, title, fname, xlabel="Alerts"):
    fig, ax = plt.subplots(figsize=(8, max(3, 0.35 * len(series) + 1)))
    series.sort_values().plot.barh(ax=ax, color=COLOR)
    ax.set_title(title, loc="left", fontsize=12, fontweight="bold")
    ax.set_xlabel(xlabel)
    ax.spines[["top", "right"]].set_visible(False)
    for i, v in enumerate(series.sort_values()):
        ax.text(v, i, f" {v}", va="center", fontsize=9)
    fig.tight_layout()
    fig.savefig(FIG / fname, dpi=150)
    plt.close(fig)


def explore(df):
    barh(df["Event_Type"].value_counts(), "Alerts by event type", "eda_event_type.png")
    sev = df["Severity"].value_counts().reindex(["Low", "Medium", "High", "Critical"]).fillna(0).astype(int)
    barh(sev, "Alerts by severity", "eda_severity.png")
    barh(df["Hostname"].value_counts().head(10), "Top hosts by alert count", "eda_top_hosts.png")
    tech = df.loc[df["MITRE_Technique"] != "", "MITRE_Technique"].value_counts().head(10)
    barh(tech, "Top MITRE ATT&CK techniques", "eda_mitre.png")
    hourly = pd.crosstab(df["Timestamp"].dt.hour, df["Label"]).reindex(range(24), fill_value=0)
    fig, ax = plt.subplots(figsize=(9, 3.5))
    hourly.plot(ax=ax, color={"Normal": "#9aa5b1", "Suspicious": "#c0392b"})
    ax.set_title("Alerts per hour of day: suspicious activity peaks off-hours", loc="left", fontsize=12, fontweight="bold")
    ax.set_xlabel("Hour of day")
    ax.set_ylabel("Alerts")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIG / "eda_hourly.png", dpi=150)
    plt.close(fig)

    answers = {
        "Most frequent alert": df["Event_Type"].value_counts().idxmax(),
        "Host with most alerts": df["Hostname"].value_counts().idxmax(),
        "Most frequent MITRE technique": tech.idxmax() if len(tech) else "n/a",
        "High/Critical alerts": int(df["Severity"].isin(["High", "Critical"]).sum()),
        "Suspicious share": f"{(df['Label'] == 'Suspicious').mean():.1%}",
        "Alerts on PHI systems (criticality >= 3)": int((df["Asset_Criticality"] >= 3).sum()),
    }
    return answers


def main():
    raw = pd.read_csv(RAW)
    df, log = clean(raw)
    df.to_csv(CLEAN, index=False)
    (ROOT / "reports").mkdir(exist_ok=True)
    log.to_csv(ROOT / "reports" / "cleaning_log.csv", index=False)
    print("\n=== CLEANING LOG ===")
    print(log.to_string(index=False))
    print(f"\nRaw rows: {len(raw)}  ->  clean rows: {len(df)}")
    print("\n=== EXPLORATION ===")
    for k, v in explore(df).items():
        print(f"{k:<42}: {v}")
    print(f"\nCharts saved in {FIG}")


if __name__ == "__main__":
    main()
