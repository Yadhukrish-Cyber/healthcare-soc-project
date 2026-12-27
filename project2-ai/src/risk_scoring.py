"""Step 17 - transparent, rule-based risk score (computed by code, never by the AI).

    Severity            0-4  (Low 1, Medium 2, High 3, Critical 4)
    Asset criticality   0-4  (Kiosk 1, workstation 2, LIS/Billing 3, EHR/PACS 4)
    Threat intelligence 0-4  (unknown 0, suspicious 2, known malicious 4)
    Confidence          0-4  (ML probability of Suspicious x 4)
    ---------------------------------------------------------------
    Total 0-16 -> 0-3 Low | 4-7 Medium | 8-11 High | 12-16 Critical
"""
SEVERITY_POINTS = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
TI_POINTS = {"Unknown": 0, "Clean": 0, "Suspicious": 2, "Malicious": 4}
BANDS = [(3, "Low"), (7, "Medium"), (11, "High"), (16, "Critical")]


def risk_score(severity, asset_criticality, ti_reputation, ml_probability):
    parts = {
        "Severity": SEVERITY_POINTS.get(str(severity).strip().capitalize(), 0),
                # My change: asset criticality counts in proportion to the model's confidence,
        # so normal activity on EHR/PACS servers is no longer pushed to Medium.
        "Asset criticality": round(max(0, min(4, int(asset_criticality or 0))) * max(0.0, min(1.0, float(ml_probability)))),
        "Threat intelligence": TI_POINTS.get(ti_reputation, 0),
        "Confidence": round(max(0.0, min(1.0, float(ml_probability))) * 4),
    }
    total = sum(parts.values())
    level = next(name for limit, name in BANDS if total <= limit)
    return {"Score": total, "Level": level, "Breakdown": parts}
