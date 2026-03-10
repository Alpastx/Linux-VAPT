# Report Formats

LinVAPT generates reports in three formats: JSON, TXT, and CSV. Reports are timestamped and saved to the configured output directory (default: `./reports/`).

---

## Filename Convention

```
scan_YYYY-MM-DD_HHMMSS.json
scan_YYYY-MM-DD_HHMMSS.txt
scan_YYYY-MM-DD_HHMMSS.csv
```

Example: `scan_2026-03-11_143000.json`

---

## JSON Format

The most complete format. Contains all metadata and full finding details.

```json
{
  "scan_timestamp": "2026-03-11T14:30:00.123456",
  "scan_duration_seconds": 142.7,
  "target": "127.0.0.1",
  "modules_run": ["port_scan", "firewall", "privesc", "user_activity"],
  "failed_modules": [],
  "skipped_modules": ["openscap"],
  "findings_count": {
    "CRITICAL": 3,
    "HIGH": 8,
    "MEDIUM": 5,
    "LOW": 2
  },
  "target_summaries": {
    "172.28.0.10": {
      "CRITICAL": 3,
      "HIGH": 8,
      "MEDIUM": 5,
      "LOW": 2
    }
  },
  "findings": [
    {
      "finding_id": "a3b7c912",
      "timestamp": "2026-03-11T14:30:15.456789",
      "title": "Dangerous SUID binary: /usr/bin/python3",
      "description": "'/usr/bin/python3' has the SUID bit and is in GTFOBins — can escalate to root.",
      "severity": "CRITICAL",
      "category": "Privilege Escalation",
      "remediation": "Remove SUID bit: `chmod u-s /usr/bin/python3`",
      "evidence": "[172.28.0.10] find / -perm -4000: /usr/bin/python3 (SUID, GTFOBins)",
      "tags": ["host:172.28.0.10", "suid", "gtfobins", "privesc"]
    }
  ]
}
```

### Field Reference

| Field | Type | Description |
|-------|------|-------------|
| `scan_timestamp` | ISO 8601 string | When the scan started |
| `scan_duration_seconds` | float | Total scan duration |
| `target` | string | Primary scan target (local mode) |
| `modules_run` | list[str] | Module names that executed successfully |
| `failed_modules` | list[str] | Module names that errored or timed out |
| `skipped_modules` | list[str] | Module names skipped (disabled or tool missing) |
| `findings_count` | dict | Count per severity level |
| `target_summaries` | dict | Per-host counts (remote mode only) |
| `findings` | list | Array of Finding objects (see below) |

### Finding Object Fields

| Field | Type | Description |
|-------|------|-------------|
| `finding_id` | string | 8-character unique ID |
| `timestamp` | ISO 8601 string | When the finding was created |
| `title` | string | Short one-line summary |
| `description` | string | Full description with details |
| `severity` | string | CRITICAL / HIGH / MEDIUM / LOW |
| `category` | string | Scanner category |
| `remediation` | string | How to fix the issue |
| `evidence` | string | Raw command output or file evidence |
| `tags` | list[str] | Searchable tags |

---

## TXT Format

Human-readable plain text generated via a Jinja2 template. Designed for email reports, printing, or review in a text editor.

```
================================================================================
LINVAPT SECURITY SCAN REPORT
================================================================================
Generated: 2026-03-11 14:30:00 UTC
Target:    127.0.0.1
Duration:  142.7 seconds
Modules:   port_scan, firewall, privesc, user_activity

SUMMARY
-------
  CRITICAL : 3
  HIGH     : 8
  MEDIUM   : 5
  LOW      : 2
  Total    : 18

================================================================================
FINDINGS
================================================================================

[CRITICAL] Dangerous SUID binary: /usr/bin/python3
ID:          a3b7c912
Category:    Privilege Escalation
Timestamp:   2026-03-11 14:30:15
Tags:        suid, gtfobins, privesc

Description:
  '/usr/bin/python3' has the SUID bit and is in GTFOBins — can escalate to root.

Remediation:
  Remove SUID bit: chmod u-s /usr/bin/python3

Evidence:
  find / -perm -4000: /usr/bin/python3 (SUID, GTFOBins)

--------------------------------------------------------------------------------
...
================================================================================
END OF REPORT
================================================================================
```

---

## CSV Format

One row per finding. Suitable for importing into spreadsheets or feeding into other tools.

```csv
finding_id,timestamp,title,severity,category,description,remediation,evidence,tags
a3b7c912,2026-03-11T14:30:15,Dangerous SUID binary: /usr/bin/python3,CRITICAL,Privilege Escalation,"'/usr/bin/python3' has the SUID bit...","Remove SUID bit: chmod u-s /usr/bin/python3","find / -perm -4000: /usr/bin/python3","suid;gtfobins;privesc"
...
```

**Note**: Tags are joined with `;` in CSV format.

---

## Managing Reports

```bash
# List saved reports
linvapt report --list

# Display a JSON report in the console
linvapt report --show reports/scan_2026-03-11_143000.json

# Re-export a JSON report to CSV
linvapt report --export reports/scan_2026-03-11_143000.json --format csv

# Re-export to TXT
linvapt report --export reports/scan_2026-03-11_143000.json --format txt
```

---

## Filtering by Severity

You can filter findings at scan time:

```bash
# Only show and save CRITICAL and HIGH
linvapt scan --all --min-severity high --format json
```

This filter applies to both the console output and file reports.

---

## Programmatic Access

```python
import json

with open("reports/scan_2026-03-11_143000.json") as f:
    report = json.load(f)

# Get all CRITICAL findings
criticals = [f for f in report["findings"] if f["severity"] == "CRITICAL"]

# Filter by tag
suid_findings = [f for f in report["findings"] if "suid" in f["tags"]]

# Per-target summary (remote scans)
for host, counts in report.get("target_summaries", {}).items():
    print(f"{host}: {counts}")
```
