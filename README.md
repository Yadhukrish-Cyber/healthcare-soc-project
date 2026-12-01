# Mini Security Operations Centre for a Hospital (Project 1)

Microsoft Sentinel + Windows Security Events (Azure Monitor Agent) + KQL + MITRE ATT&CK,
for a fictional hospital (St. Aurelia General Hospital). Synthetic data and safe simulations only.

- Objective: detect and investigate attacks that threaten patient data on a simulated clinical workstation
- Scope: one Azure lab workspace, one Windows VM (NURSE-WS01), synthetic datasets
- Tools: Azure, Log Analytics, Microsoft Sentinel, KQL, MITRE ATT&CK Navigator, Python
- Student: <Yadhu>    Start date: <12/10/2026>

## Contents
- `simulation/Invoke-HospitalAttackSim.ps1` safe attack-behaviour simulation (run on the lab VM only)
- `kql/kql_library.kql` 20 KQL queries
- `detections/detection_catalogue.md` 10 detection rules with MITRE mapping
- `mitre/detection_mapping.csv` mapping table
- `incidents/IR_template.md` incident report template
- `threat-hunting/hunt_template.md` hunt template + 10 hypotheses
- `data/` synthetic security events + ransomware timeline (`python data/generate_p1_data.py`)
- `python/soc_log_analyzer.py` log analyzer:
  `python python/soc_log_analyzer.py data/security_events_sample.csv --out output`
