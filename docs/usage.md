# Usage Guide

LinVAPT is a command-line tool with three subcommands: `scan`, `report`, and `schedule`.

---

## Global Options

```
linvapt [OPTIONS] COMMAND

Options:
  -c, --config FILE   Path to config.yaml (default: ./config.yaml)
  -v, --verbose       Enable debug logging
  --version           Show version and exit
  --help              Show help
```

---

## `linvapt scan` — Run Scans

### Synopsis

```
linvapt scan [OPTIONS]
```

### Options

| Option | Description |
|--------|-------------|
| `--all` | Run all enabled modules from config.yaml |
| `-m, --module NAME` | Run a specific module (repeatable) |
| `-t, --target HOST` | Override scan target IP/hostname (local mode) |
| `-r, --remote FILE` | Path to targets.txt for SSH remote scanning |
| `-f, --format FORMATS` | Report formats: `json,txt,csv` (comma-separated) |
| `-o, --output-dir DIR` | Directory to save reports |
| `--no-report` | Print to console only, do not save files |
| `--min-severity LEVEL` | Minimum severity to display: LOW, MEDIUM, HIGH, CRITICAL |
| `--list-modules` | List all available scanner modules and exit |

### Examples

```bash
# Run all enabled modules (local)
linvapt scan --all

# Run specific modules only
linvapt scan --module port_scan --module firewall

# Run all, save JSON and TXT reports
linvapt scan --all --format json,txt

# Override target for port scanning
linvapt scan --module port_scan --target 10.0.0.5

# Show only HIGH and above findings
linvapt scan --all --min-severity high

# Remote scan against multiple SSH targets
linvapt scan --all --remote targets.txt

# Remote scan, specific modules, JSON output
linvapt scan --module privesc --module user_activity --remote targets.txt --format json

# Print to console only (no files)
linvapt scan --all --no-report

# List available modules
linvapt scan --list-modules
```

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no CRITICAL findings |
| `1` | Argument or configuration error |
| `2` | Scan completed, CRITICAL findings were found |

---

## `linvapt report` — View and Export Reports

### Synopsis

```
linvapt report [OPTIONS]
```

### Options

| Option | Description |
|--------|-------------|
| `--list` | List all saved report files with size and date |
| `--show FILE` | Display a saved JSON report in the console |
| `--export FILE` | Re-export a saved JSON report to TXT or CSV |
| `-f, --format FMT` | Format for `--export`: `txt` or `csv` |

### Examples

```bash
# List all saved reports
linvapt report --list

# Display a specific report
linvapt report --show reports/scan_2026-03-11_143000.json

# Export a JSON report to CSV
linvapt report --export reports/scan_2026-03-11_143000.json --format csv

# Export to TXT
linvapt report --export reports/scan_2026-03-11_143000.json --format txt
```

---

## `linvapt schedule` — Automate Scans

Manages cron jobs for automated periodic scanning. Uses `python-crontab` (or writes directly to `/etc/cron.d/linvapt` if not available).

### Synopsis

```
linvapt schedule [OPTIONS]
```

### Options

| Option | Description |
|--------|-------------|
| `--daily` | Schedule a scan at midnight every day |
| `--weekly` | Schedule a scan every Sunday at midnight |
| `--monthly` | Schedule a scan on the 1st of each month at midnight |
| `--remove` | Remove all LinVAPT cron jobs |
| `--list` | List current LinVAPT cron jobs |

### Examples

```bash
# Schedule daily scans
linvapt schedule --daily

# Schedule weekly scans
linvapt schedule --weekly

# List scheduled jobs
linvapt schedule --list

# Remove all scheduled jobs
linvapt schedule --remove
```

Scan output is written to the log file defined in `config.yaml` under `scheduler.log_file` (default: `/var/log/linvapt/scheduled.log`).

---

## Workflow Examples

### Local assessment of the current system

```bash
linvapt scan --all --format json,txt,csv --output-dir ./reports
linvapt report --list
linvapt report --show reports/scan_2026-03-11_143000.json
```

### Red team assessment of a remote target

```bash
# 1. Prepare targets file
echo "root@192.168.1.100:compromisedpassword" > targets.txt

# 2. Run all modules remotely
linvapt scan --all --remote targets.txt --format json --output-dir ./reports

# 3. View results
linvapt report --list
linvapt report --show reports/scan_2026-03-11_*.json
```

### Lab training with vulnerable container

```bash
# 1. Start the lab
docker compose up -d target

# 2. Scan the lab container
echo "root@172.28.0.10:toor" > targets.txt
docker compose run --rm scanner linvapt scan --all --remote targets.txt

# 3. Review findings
docker compose run --rm scanner linvapt report --list
```
