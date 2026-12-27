"""Feature engineering shared by training, the pipeline and the Streamlit app.

Raw identifiers (Alert_ID, IPs, usernames) are NOT fed to the model; only behaviour features.
"""
import re

import pandas as pd

CATEGORICAL = ["Event_Type", "Process", "Severity"]
NUMERIC = ["Asset_Criticality", "Failed_Logins", "Hour", "Off_Hours", "Encoded_Command", "User_Alerts_Last_Hour"]
SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
ENCODED_RE = re.compile(r"(?i)(?:\s-e(?:nc|ncodedcommand)?\s|frombase64string|\biex\b|invoke-expression)")


def user_alerts_last_hour(df):
    """For each alert: number of alerts from the same user in the previous 60 minutes (including itself)."""
    counts = pd.Series(1, index=df.index, dtype=int)
    ts = pd.to_datetime(df["Timestamp"], errors="coerce")
    for _, idx in df.groupby("Username").groups.items():
        sub = ts.loc[idx].sort_values()
        times = sub.values
        left = 0
        for right in range(len(times)):
            while times[right] - times[left] > pd.Timedelta(hours=1).to_timedelta64():
                left += 1
            counts.loc[sub.index[right]] = right - left + 1
    return counts


def _col(df, name, default):
    """Return a column as a Series even when the field is missing (e.g. a pasted alert without 'Command')."""
    if name in df:
        return df[name]
    return pd.Series(default, index=df.index)


def build_features(df, with_context=True):
    out = pd.DataFrame(index=df.index)
    for c in CATEGORICAL:
        out[c] = _col(df, c, "Unknown").fillna("Unknown").astype(str).replace("", "Unknown")
    ts = pd.to_datetime(_col(df, "Timestamp", None), errors="coerce")
    out["Hour"] = ts.dt.hour.fillna(12).astype(int)
    out["Off_Hours"] = ((out["Hour"] < 7) | (out["Hour"] >= 20)).astype(int)
    out["Asset_Criticality"] = pd.to_numeric(_col(df, "Asset_Criticality", 2), errors="coerce").fillna(2).astype(int)
    out["Failed_Logins"] = pd.to_numeric(_col(df, "Failed_Logins", 0), errors="coerce").fillna(0).astype(int)
    cmd = _col(df, "Command", "").fillna("").astype(str) + " "
    out["Encoded_Command"] = cmd.str.contains(ENCODED_RE).astype(int)
    if with_context and "Username" in df and len(df) > 1:
        out["User_Alerts_Last_Hour"] = user_alerts_last_hour(df)
    else:
        out["User_Alerts_Last_Hour"] = 1
    return out[CATEGORICAL + NUMERIC]
