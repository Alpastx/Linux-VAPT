# Architecture

## Overview

LinVAPT uses a modular pipeline architecture. Each security domain is an independent scanner module that produces a list of standardised `Finding` objects. A central `ScanEngine` orchestrates the modules, collects findings, and passes them to the report system.

```
CLI (click)
    │
    ├─ scan ──► ScanEngine
    │               │
    │               ├─ LocalExecutor (subprocess + filesystem)
    │               │       └─ Scanner modules × 10
    │               │
    │               └─ RemoteExecutor (paramiko SSH + SFTP)
    │                       └─ Scanner modules × 10 (same code)
    │
    │           ScanResult (list[Finding])
    │               │
    │               ├─ ReportGenerator → JSON / CSV / TXT files
    │               └─ console.py → Rich console output
    │
    ├─ report ──► list / show / export saved reports
    │
    └─ schedule ──► CronScheduler → python-crontab
```

---

## Core Data Model

### `Finding`

Every scanner produces `Finding` objects with a uniform schema:

| Field | Type | Description |
|-------|------|-------------|
| `finding_id` | `str` | 8-character UUID prefix |
| `timestamp` | `datetime` | UTC time of discovery |
| `title` | `str` | Short summary (one line) |
| `description` | `str` | Full details |
| `severity` | `Severity` | CRITICAL / HIGH / MEDIUM / LOW |
| `category` | `str` | Scanner category (e.g. "Network", "Privilege Escalation") |
| `remediation` | `str` | Recommended fix |
| `evidence` | `str` | Raw command output or path that triggered the finding |
| `tags` | `list[str]` | Searchable tags (e.g. `["suid", "gtfobins"]`) |

### `Severity`

```python
class Severity(IntEnum):
    LOW      = 1
    MEDIUM   = 2
    HIGH     = 3
    CRITICAL = 4
```

Findings are sorted highest-severity-first in all reports.

---

## Executor Abstraction

The key design decision that enables both local and remote scanning is the `Executor` protocol. Every scanner uses `self.executor` instead of calling `subprocess` or `pathlib.Path` directly.

```
┌─────────────────────────────────────────────────────────────┐
│                   Executor (Protocol)                       │
│  run_cmd(cmd) → CommandResult                               │
│  read_file(path) → str | None                               │
│  file_exists(path) → bool                                   │
│  file_stat(path) → dict | None                              │
│  tool_available(name) → bool                                │
│  glob_files(dir, pattern) → list[str]                       │
│  list_dir(path) → list[str]                                 │
└───────────────┬─────────────────────────┬───────────────────┘
                │                         │
   ┌────────────▼──────────┐   ┌──────────▼──────────────────┐
   │   LocalExecutor        │   │    RemoteExecutor            │
   │  subprocess.run()      │   │    paramiko.SSHClient        │
   │  Path.read_text()      │   │    SFTP file reading         │
   │  shutil.which()        │   │    exec_command()            │
   └───────────────────────┘   └─────────────────────────────┘
```

`LocalExecutor` is the default. `RemoteExecutor` is injected when `--remote` is specified.

---

## Scanner Module Lifecycle

Each module follows the same pattern:

```python
class MyScannerModule(BaseScanner):
    name = "My Scanner"
    category = "Category"

    def run(self) -> list[Finding]:
        if not self.executor.tool_available("required-tool"):
            return []           # graceful skip

        result = self.executor.run_cmd("cmd ...", timeout=60)
        content = self.executor.read_file("/etc/some/file")

        findings = []
        # ... analysis logic ...
        findings.append(Finding(title=..., severity=..., ...))
        return findings
```

Key properties:
- `run()` must never raise exceptions — catch and return `[]` or a diagnostic finding
- Tools or files that are unavailable cause a graceful skip, not a crash
- The same module code runs unchanged in local and remote mode

---

## Remote Scan Flow

```
targets.txt
    │
    ▼
parse_targets_file()  →  [TargetSpec(host, user, password, port), ...]
    │
    ▼
ScanEngine._run_remote()
    │
    ├─ for each TargetSpec:
    │       RemoteExecutor(host, user, password)  ← paramiko SSH connection
    │       _build_registry(config, executor)      ← re-instantiate all scanners
    │       _execute_modules(modules, registry)    ← run all selected scanners
    │       tag findings with host: label
    │       merge into ScanResult
    │
    └─ return merged ScanResult with target_summaries dict
```

---

## Report Generation

```
ScanResult.sorted_findings()
    │
    ├─ console.py
    │       Rich tables (grouped by category, colour-coded by severity)
    │       Per-target summary table (remote scans)
    │
    └─ ReportGenerator.save()
            ├─ JSON: json.dump() with full finding dict
            ├─ CSV: csv.DictWriter() with one row per finding
            └─ TXT: Jinja2 template (report.txt.j2)
```

Reports are timestamped: `scan_YYYY-MM-DD_HHMMSS.{json,csv,txt}`

---

## Directory Structure

```
linvapt/
├── cli.py              # Click CLI: scan / report / schedule commands
├── engine.py           # ScanEngine orchestrator
├── config.py           # YAML config loader (dataclasses)
├── finding.py          # Finding dataclass
├── severity.py         # Severity enum
├── scanner/
│   ├── base.py         # BaseScanner abstract class
│   ├── port_scan.py
│   ├── firewall.py
│   ├── lynis_scan.py
│   ├── openscap.py
│   ├── user_activity.py
│   ├── web_scan.py
│   ├── ssl_scan.py
│   ├── privesc.py
│   ├── file_exposure.py
│   └── anomaly.py
├── report/
│   ├── console.py      # Rich terminal output
│   ├── generator.py    # JSON/CSV/TXT file export
│   └── templates/
│       └── report.txt.j2
├── scheduler/
│   └── cron.py         # python-crontab integration
└── utils/
    ├── logger.py       # Rich logging
    ├── shell.py        # CommandResult, local run()
    ├── remote.py       # Executor protocol, LocalExecutor, RemoteExecutor
    └── targets.py      # targets.txt parser
```
