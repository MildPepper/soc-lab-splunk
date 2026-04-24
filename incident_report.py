import requests
import json
from datetime import datetime
import urllib3
urllib3.disable_warnings()

# Splunk connection settings
SPLUNK_HOST = "localhost"
SPLUNK_PORT = "8089"
USERNAME = "admin"
PASSWORD = "mSpid8%7%nk"  # put your actual password

BASE_URL = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}"

def run_search(query, earliest="-24h"):
    # Create search job
    response = requests.post(
        f"{BASE_URL}/services/search/jobs",
        auth=(USERNAME, PASSWORD),
        data={"search": query, "earliest_time": earliest, "output_mode": "json"},
        verify=False
    )
    job_id = response.json()["sid"]
    
    # Wait for job to finish
    while True:
        status = requests.get(
            f"{BASE_URL}/services/search/jobs/{job_id}",
            auth=(USERNAME, PASSWORD),
            params={"output_mode": "json"},
            verify=False
        ).json()
        if status["entry"][0]["content"]["isDone"]:
            break
    
    # Get results
    results = requests.get(
        f"{BASE_URL}/services/search/jobs/{job_id}/results",
        auth=(USERNAME, PASSWORD),
        params={"output_mode": "json", "count": 10},
        verify=False
    ).json()
    
    return results.get("results", [])

searches = {
    "Brute Force Attempts": "search index=main sourcetype=WinEventLog:Security EventCode=4625 | stats count by Account_Name | where count > 3",
    "Success After Brute Force": "search index=main sourcetype=WinEventLog:Security (EventCode=4625 OR EventCode=4624) | stats count(eval(EventCode=4625)) as Failures, count(eval(EventCode=4624)) as Successes by Account_Name | where Failures > 2 AND Successes > 0",
    "Scheduled Task Creation": "search index=main sourcetype=WinEventLog:Security EventCode=4698 | stats count by Account_Name, host"
}

timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
report_lines = []
report_lines.append("=" * 60)
report_lines.append("  SOC INCIDENT REPORT")
report_lines.append(f"  Generated: {timestamp}")
report_lines.append("  Analyst: Meet Patel")
report_lines.append("=" * 60)

for name, query in searches.items():
    report_lines.append(f"\n[DETECTION] {name}")
    report_lines.append("-" * 40)
    try:
        results = run_search(query)
        if results:
            for r in results:
                for k, v in r.items():
                    if not k.startswith("_"):
                        report_lines.append(f"  {k}: {v}")
                report_lines.append("")
        else:
            report_lines.append("  No events detected in last 24 hours.")
    except Exception as e:
        report_lines.append(f"  Error: {e}")

report_lines.append(f"\n{'=' * 60}")
report_lines.append("  END OF REPORT")
report_lines.append(f"{'=' * 60}")

filename = f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
with open(filename, "w") as f:
    f.write("\n".join(report_lines))

print("\n".join(report_lines))
print(f"\nReport saved: {filename}")