
# 🛡️ Home SOC Lab — Threat Detection with Splunk

A home Security Operations Center (SOC) lab built to simulate, detect, and respond to real attack techniques using Splunk SIEM. All detections are based on actual Windows Security Event logs generated on a live system.

---

## 📌 Objective

Build a functional SOC environment that mirrors real enterprise security operations — ingesting logs, writing detection rules, simulating adversary techniques, and automating incident reporting.

---

## 🧱 Architecture

```
Windows Machine (Log Source)
        ↓
Windows Event Logs (Security, System, Application)
        ↓
Splunk Enterprise (SIEM)
        ↓
SPL Detection Rules → Alerts → Dashboard
        ↓
Python Automated Incident Report
```

---

## ⚔️ Attack Simulations (Atomic Red Team)

Attacks were simulated using [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam), mapped to the MITRE ATT&CK framework.

| Technique ID | Name | Result |
|---|---|---|
| T1110.001 | Brute Force — Password Guessing | ✅ Detected |
| T1059.001 | PowerShell Execution | ✅ Detected |
| T1053.005 | Scheduled Task Creation | ✅ Detected |

---

## 🔍 Detection Rules (SPL Queries)

### 1. Brute Force Login Detection
Detects accounts with more than 3 failed login attempts.
```spl
index=main sourcetype=WinEventLog:Security EventCode=4625
| stats count by Account_Name, host
| where count > 3
```

### 2. Successful Login After Brute Force
Detects the classic attacker pattern — repeated failures followed by a success.
```spl
index=main sourcetype=WinEventLog:Security (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) as Failures,
        count(eval(EventCode=4624)) as Successes by Account_Name
| where Failures > 2 AND Successes > 0
```

### 3. Security Event Timeline
Visualizes all security event types over time to identify anomalous spikes.
```spl
index=main sourcetype=WinEventLog:Security
| timechart count by EventCode
```

---

## 📊 Dashboard

SOC Threat Detection Dashboard built in Splunk with three panels:
- **Brute Force Attempts** — table of accounts with repeated failures
- **Success After Brute Force** — accounts showing attacker credential pattern
- **Security Event Timeline** — line chart of all event types over time

---

## 🤖 Automated Incident Reporting

A Python script (`incident_report.py`) connects to Splunk's REST API and automatically generates a timestamped incident report by running all detection queries.

**Sample Output:**
```
============================================================
  SOC INCIDENT REPORT
  Generated: 2026-04-24 17:39:51
  Analyst: Meet Patel
============================================================

[DETECTION] Brute Force Attempts
----------------------------------------
  Account_Name: mrpat
  count: 5

[DETECTION] Success After Brute Force
----------------------------------------
  Account_Name: -
  Failures: 5
  Successes: 1

[DETECTION] Scheduled Task Creation
----------------------------------------
  No events detected in last 24 hours.

============================================================
  END OF REPORT
============================================================
```

---

## 🔑 Key Windows Event Codes

| Event Code | Description | Relevance |
|---|---|---|
| 4624 | Successful logon | Baseline / post-attack success |
| 4625 | Failed logon | Brute force indicator |
| 4698 | Scheduled task created | Persistence technique |
| 4732 | User added to admin group | Privilege escalation |
| 4740 | Account locked out | Brute force consequence |

---

## 🛠️ Tools Used

- **Splunk Enterprise** — SIEM, log ingestion, detection, dashboards
- **Atomic Red Team** — MITRE ATT&CK mapped attack simulation
- **Python + Requests** — Splunk REST API automation
- **Windows Event Logs** — primary log source

---

## 📁 Files

| File | Description |
|---|---|
| `incident_report.py` | Python script for automated SOC reporting |
| `queries.spl` | All SPL detection queries |

---

## 🧠 What I Learned

- How a SIEM ingests and normalizes logs from endpoint sources
- Writing SPL queries to detect real attack patterns (brute force, persistence)
- Difference between false positives and true positives in alert triage
- How MITRE ATT&CK techniques map to Windows Event Codes
- Automating SOC workflows using Splunk's REST API

---

## 📌 MITRE ATT&CK Coverage

- [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — Brute Force: Password Guessing
- [T1059.001](https://attack.mitre.org/techniques/T1059/001/) — Command and Scripting: PowerShell
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) — Scheduled Task/Job
```



