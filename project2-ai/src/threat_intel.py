"""Step 18 - indicator enrichment.

1. Local feed (threat-intel/local_ioc_feed.csv) - always used, works offline.
2. Optional AbuseIPDB lookup for PUBLIC IPs if ABUSEIPDB_API_KEY is set in the environment / .env.
   Respect the free-tier daily limit and terms of use. Never send internal hospital IPs.
"""
import ipaddress
import json
import os
import re
import urllib.parse
import urllib.request
from functools import lru_cache
from pathlib import Path

import pandas as pd

FEED = Path(__file__).resolve().parents[1] / "threat-intel" / "local_ioc_feed.csv"
RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_HASH = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|example|ru|cn|xyz|info)\b", re.I)
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
RANK = {"Unknown": 0, "Clean": 0, "Suspicious": 1, "Malicious": 2}


@lru_cache(maxsize=1)
def feed():
    return pd.read_csv(FEED).fillna("")


def extract_indicators(alert):
    text = " ".join(str(alert.get(k) or "") for k in ("Source_IP", "Destination_IP", "Command", "Description"))
    found = []
    for ip in RE_IP.findall(text):
        try:
            ipaddress.ip_address(ip)
            found.append(("ip", ip))
        except ValueError:
            pass
    found += [("hash", h.lower()) for h in RE_HASH.findall(text)]
    found += [("domain", d.lower()) for d in RE_DOMAIN.findall(text)]
    return list(dict.fromkeys(found))


def _abuseipdb(ip):
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key or not ipaddress.ip_address(ip).is_global:
        return None
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            score = json.load(r)["data"]["abuseConfidenceScore"]
    except Exception:
        return None
    rep = "Malicious" if score >= 75 else "Suspicious" if score >= 25 else "Clean"
    return {"Indicator": ip, "Type": "ip", "Reputation": rep, "Source": "AbuseIPDB", "Confidence": f"{score}%", "Related_Threat": ""}


def enrich(alert):
    results = []
    f = feed()
    for typ, value in extract_indicators(alert):
        hit = f[f["Indicator"].str.lower() == value]
        if not hit.empty:
            results.append(hit.iloc[0].to_dict())
            continue
        online = _abuseipdb(value) if typ == "ip" else None
        if online:
            results.append(online)
        elif typ == "ip" and any(ipaddress.ip_address(value) in n for n in INTERNAL_NETS):
            results.append({"Indicator": value, "Type": typ, "Reputation": "Clean", "Source": "Internal hospital range",
                            "Confidence": "Medium", "Related_Threat": ""})
        else:
            results.append({"Indicator": value, "Type": typ, "Reputation": "Unknown", "Source": "Not in feed",
                            "Confidence": "Low", "Related_Threat": ""})
    worst = max((r["Reputation"] for r in results), key=lambda r: RANK.get(r, 0), default="Unknown")
    return {"Overall": worst, "Indicators": results}
