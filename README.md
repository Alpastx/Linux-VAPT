<div align="center">

# 🛡️ LinVAPT

### Linux Vulnerability Assessment & Penetration Testing Scanner

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Platform](https://img.shields.io/badge/Container-Kali%20Linux-557C94?style=flat-square&logo=kalilinux&logoColor=white)](https://kali.org)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white)](https://docker.com)
[![Tests](https://img.shields.io/badge/Tests-95%20passing-22c55e?style=flat-square)](./tests)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](./LICENSE)

**A modular, command-line security scanner for Red Hat-family Linux systems.**  
Detects misconfigurations, privilege escalation paths, exposed services, and compliance gaps — locally or remotely over SSH.

[Features](#features) · [Quick Start](#quick-start) · [CLI Reference](#cli-reference) · [Remote Scanning](#remote-scanning) · [Vulnerable Lab](#vulnerable-lab) · [Reports](#reports) · [Architecture](#architecture) · [Docs](#documentation)

</div>

---

## Overview

LinVAPT is a professional-grade VAPT tool purpose-built for **RHEL / Rocky Linux** environments. It orchestrates ten security scanner modules through a unified CLI, runs scans locally or across multiple remote hosts via SSH, and produces human-readable HTML dashboards alongside JSON, CSV, and TXT machine-readable reports.

It is designed for:
- **Pentesters** performing black-box or grey-box assessments of Linux servers
- **Security engineers** running recurring hardening audits
- **Red teams** emulating attacker reconnaissance and privilege-escalation chains
- **Compliance teams** validating CIS benchmarks and SCAP profiles

---

## Features

### 10 Scanner Modules

| Module | Key Checks | Tools Used |
|---|---|---|
| **Port Scan** | Open ports, service versions, default/dangerous services | Nmap |
| **Firewall** | iptables / firewalld rules, open-everything policies, default-accept | iptables, firewall-cmd |
| **Lynis Audit** | CIS hardening score, kernel parameters, PAM, boot security | Lynis |
| **OpenSCAP** | CVE patch gaps, SCAP compliance profiles, failed rules | oscap, openscap-utils |
| **User Activity** | Bash history anomalies, sudo log abuse, `.env` / credential exposure, SSH key leaks | auditd, /var/log |
| **Web Scan** | OWASP Top-10, XSS, SQLi, CSRF, exposed paths via ZAP spider | OWASP ZAP |
| **SSL/TLS** | Weak ciphers, expired certs, POODLE/BEAST/ROBOT, HSTS gaps | testssl.sh |
| **Priv Esc** | SUID/SGID binaries, sudoers NOPASSWD, world-writable dirs, PATH hijacking, dangerous capabilities | find, getcap |
| **File Exposure** | Config backups, DB dumps, `.git` in web roots, plaintext secrets, world-readable shadow | find, stat |
| **Anomaly Detection** | Login spikes, failed auth surges, high CPU/memory, unusual outbound connections, cron abuse | psutil, wtmp, lastb |

### Core Capabilities

- **Local & Remote Scanning** — unified `Executor` abstraction runs the same modules locally or over SSH (`paramiko`)
- **Multi-target Campaigns** — scan a fleet of hosts from a `targets.txt` file in a single command
- **HTML Dashboard Reports** — interactive dark-themed report with severity donut chart, category grouping, collapsible findings, full-text search, and severity filters
- **Folder-based Report Storage** — each scan creates `reports/<timestamp>_<target>/` with all formats side-by-side
- **4 Report Formats** — `html`, `json`, `csv`, `txt` (Jinja2-templated)
- **Scheduled Scanning** — built-in cron job management (daily / weekly / monthly)
- **Vulnerable Lab** — a deliberately broken Docker container with 16+ planted vulnerabilities for testing

---

## Quick Start

### Docker (Recommended)

No local tool installation needed. Everything runs inside a **Kali Linux** container — nmap, lynis, testssl.sh, zaproxy, openscap, nikto, gobuster, hydra and more are all pre-installed.

```bash
# Clone the repo
git clone https://github.com/youruser/linvapt.git
cd linvapt

# Build the Kali scanner image (first time ~5–8 min)
docker compose build scanner

# Run a full scan — reports land in ./reports/
docker compose run --rm scanner linvapt scan --all

# Run specific modules only
docker compose run --rm scanner linvapt scan --module port_scan --module privesc

# Generate all report formats including the HTML dashboard
docker compose run --rm scanner linvapt scan --all --format json,csv,txt,html
```

Reports are written to `./reports/` on your host machine (bind-mounted into the container).

### Native Installation (Kali / Debian / RHEL)

The installer detects your package manager and installs the correct packages:

```bash
# 1. Install all system security tools (works on Kali, Debian, Ubuntu, RHEL, Rocky)
sudo bash scripts/install_tools.sh

# 2. Install the Python package (editable mode)
pip install -e ".[dev]"

# 3. Verify
linvapt --help

# 4. Run a scan
linvapt scan --all
```

**Python 3.11+ required.** See [docs/installation.md](docs/installation.md) for full dependency details.

---

## CLI Reference

### `linvapt scan`

```
linvapt scan [OPTIONS]

Options:
  --all               Run all enabled modules from config.yaml
  --module TEXT       Run a specific module (repeatable, e.g. --module port_scan --module privesc)
  --list-modules      Show all available module names and exit
  --target TEXT       Override the scan target IP / hostname
  --remote FILE       Path to targets.txt for SSH remote scanning
  --format TEXT       Comma-separated output formats: json,csv,txt,html  [default: from config]
  --config FILE       Path to config.yaml  [default: ./config.yaml]
  --output-dir DIR    Override the report output directory
  --no-report         Print results to console only, do not save files
  -h, --help          Show this message and exit
```

**Examples:**

```bash
# All modules, all formats
linvapt scan --all --format json,csv,txt,html

# Port scan + privilege escalation only
linvapt scan --module port_scan --module privesc

# Remote scan of multiple hosts
linvapt scan --all --remote targets.txt

# Override target and save HTML only
linvapt scan --all --target 10.0.0.5 --format html
```

### `linvapt report`

```
linvapt report [OPTIONS]

Options:
  --list              List all saved scan report folders
  --html FOLDER       Generate (or regenerate) an HTML report from a scan folder
  --show FOLDER       Display a saved report in the console
  --export FOLDER     Re-export to another format
  --format TEXT       Target format for --export: txt, csv, html  [default: html]
  -h, --help          Show this message and exit
```

**Examples:**

```bash
# List all past scans
linvapt report --list

# Open an existing scan as HTML
linvapt report --html reports/2026-03-11_143000_local/

# Re-export a scan to CSV
linvapt report --export reports/2026-03-11_143000_local/ --format csv

# Show findings in terminal
linvapt report --show reports/2026-03-11_143000_local/
```

### `linvapt schedule`

```
linvapt schedule [OPTIONS]

Options:
  --daily     Schedule daily scans at midnight
  --weekly    Schedule weekly scans (Sunday midnight)
  --monthly   Schedule monthly scans (1st of month, midnight)
  --remove    Remove all LinVAPT cron jobs
  --list      List currently installed LinVAPT cron jobs
  -h, --help  Show this message and exit
```

---

## Remote Scanning

LinVAPT can scan remote hosts over SSH using the same module set as local scans. This simulates a credentialed attacker or an internal auditor with shell access.

### 1. Create a targets file

```
# targets.txt — format: username@host:password[:port]
root@192.168.1.10:secretpass
admin@10.0.0.50:hunter2:2222
root@172.28.0.10:toor
```

### 2. Run the remote scan

```bash
linvapt scan --all --remote targets.txt
```

LinVAPT connects to each host in sequence, runs all modules via SSH (`paramiko`), tags every finding with the originating host, and merges results into a unified report.

### Per-target summary output

```
Remote Scan Summary
┌──────────────────┬─────────┬──────┬────────┬─────┬──────────┐
│ Host             │ Critical│ High │ Medium │ Low │ Duration │
├──────────────────┼─────────┼──────┼────────┼─────┼──────────┤
│ 192.168.1.10     │      12 │   34 │     19 │   5 │     8.2s │
│ 10.0.0.50        │       4 │   18 │     22 │   9 │     6.1s │
└──────────────────┴─────────┴──────┴────────┴─────┴──────────┘
```

See [docs/remote-scanning.md](docs/remote-scanning.md) for full documentation.

---

## Vulnerable Lab

LinVAPT ships a **deliberately vulnerable Docker container** (`Dockerfile.target`) pre-loaded with 16+ intentional vulnerabilities for safe testing.

### Start the lab

```bash
# Build and start both scanner + vulnerable target
docker compose up -d target

# Scan the vulnerable target remotely from the scanner container
docker compose run --rm scanner \
  linvapt scan --all --remote /workspace/targets.example.txt --format html
```

### Planted vulnerabilities

| # | Vulnerability | Severity | Detected By |
|---|---|---|---|
| 1 | Root password: `toor` | CRITICAL | Port Scan / User Activity |
| 2 | SSH PermitRootLogin + PasswordAuthentication | CRITICAL | Port Scan |
| 3 | Anonymous FTP with exposed SQL dump | CRITICAL | Port Scan / File Exposure |
| 4 | Sudoers `NOPASSWD: ALL` for `admin` | CRITICAL | Priv Esc |
| 5 | SUID on `find`, `python3`, `vim` | CRITICAL | Priv Esc |
| 6 | `cap_setuid` on Python3 | CRITICAL | Priv Esc |
| 7 | World-readable `/etc/shadow` | CRITICAL | File Exposure |
| 8 | No MySQL root password | HIGH | Port Scan / File Exposure |
| 9 | Redis with no auth, bound to `0.0.0.0` | HIGH | Port Scan |
| 10 | `.env` file with DB credentials in web root | HIGH | File Exposure |
| 11 | `curl \| bash` cron in world-writable `/etc/cron.d` | HIGH | User Activity / Anomaly |
| 12 | PATH hijacking via writable `/usr/local/sbin` | HIGH | Priv Esc |
| 13 | Fake `xmrig` cryptominer process | HIGH | Anomaly |
| 14 | World-readable AWS credentials in `/root/.aws/` | HIGH | File Exposure |
| 15 | Hardcoded secrets in seeded bash history | MEDIUM | User Activity |
| 16 | Weak SSL/TLS — SSLv3/TLSv1.0 enabled | MEDIUM | SSL Scan |
| + | SQL dump, config backups in web root | MEDIUM | File Exposure |

See [docs/vulnerable-lab.md](docs/vulnerable-lab.md) for setup and detailed descriptions.

---

## Reports

Every scan automatically creates a folder:

```
reports/
  2026-03-11_143022_local/          ← local scan
    report.html                     ← interactive dashboard
    report.json                     ← full machine-readable data
    report.csv                      ← flat findings table
    report.txt                      ← plain-text summary
  2026-03-11_150000_192.168.1.10/   ← remote scan
    report.html
    report.json
    ...
```

### HTML Dashboard

The HTML report is a fully self-contained, dark-themed security dashboard:

- **Summary hero** — target, scan date, duration, total findings
- **Donut chart** — severity distribution (Chart.js)
- **Click-to-filter severity cards** — Critical / High / Medium / Low
- **Module status** — ran / skipped / failed chips
- **Grouped findings** — collapsible by category
- **Expandable finding cards** — description, evidence, remediation, tags
- **Real-time search** — full-text filter across all fields
- **Print-friendly** — all details expand on print

```bash
# Open the latest HTML report
xdg-open reports/$(ls -t reports/ | head -1)/report.html

# Or regenerate HTML from a saved JSON
linvapt report --html reports/2026-03-11_143022_local/
```

See [docs/report-formats.md](docs/report-formats.md) for full schema reference.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        LinVAPT CLI                          │
│              (Click — linvapt/cli.py)                       │
└─────────────────────────┬───────────────────────────────────┘
                          │
                    ┌─────▼──────┐
                    │ ScanEngine │  linvapt/engine.py
                    └─────┬──────┘
                          │  passes Executor to each module
          ┌───────────────┼───────────────┐
          │               │               │
   ┌──────▼──────┐  ┌─────▼──────┐  ┌───▼────────────┐
   │LocalExecutor│  │RemoteExec. │  │  ScanResult    │
   │(subprocess) │  │(paramiko)  │  │  + findings[]  │
   └──────┬──────┘  └─────┬──────┘  └───┬────────────┘
          └───────┬────────┘             │
                  │                      │
    ┌─────────────▼──────────────┐       │
    │      10 Scanner Modules    │       │
    │  port_scan  firewall       │       │
    │  lynis      openscap       │───────┘
    │  user_act   web_scan       │
    │  ssl_scan   privesc        │
    │  file_exp   anomaly        │
    └────────────────────────────┘
                  │
    ┌─────────────▼──────────────────┐
    │       Report Layer             │
    │  Console (Rich)                │
    │  HTML  (Jinja2 + Chart.js)     │
    │  JSON  /  CSV  /  TXT          │
    │  Scheduler (python-crontab)    │
    └────────────────────────────────┘
```

### Key Design Decisions

| Decision | Choice | Reason |
|---|---|---|
| CLI framework | Click | Composable subcommands, type safety |
| Terminal output | Rich | Tables, panels, progress bars |
| Remote transport | Paramiko | Pure-Python SSH, no subprocess overhead |
| Executor abstraction | Protocol class | Modules work identically local or remote |
| Report templating | Jinja2 | Separates logic from presentation |
| HTML charts | Chart.js CDN | Zero build step, self-contained output |

See [docs/architecture.md](docs/architecture.md) for full details.

---

## Configuration

`config.yaml` controls every aspect of a scan:

```yaml
scan:
  target: "127.0.0.1"
  intensity: normal          # light | normal | aggressive
  modules:
    port_scan: true
    firewall: true
    lynis: true
    openscap: false          # requires oscap binary
    user_activity: true
    web_scan: false          # requires ZAP
    ssl_scan: false          # requires testssl.sh
    privesc: true
    file_exposure: true
    anomaly: true

report:
  output_dir: "./reports"
  formats:
    - json
    - csv
    - txt
    - html

anomaly:
  cpu_threshold: 85.0
  memory_threshold: 90.0
  failed_login_threshold: 5
```

See [docs/configuration.md](docs/configuration.md) for the full reference.

---

## Project Structure

```
linvapt/
├── cli.py                  # Click CLI entry point (scan / report / schedule)
├── engine.py               # Scan orchestrator, multi-target loop
├── config.py               # YAML config loader + dataclasses
├── finding.py              # Finding dataclass (title, severity, evidence, …)
├── severity.py             # Severity enum (CRITICAL > HIGH > MEDIUM > LOW)
├── scanner/
│   ├── base.py             # BaseScanner ABC + Executor injection
│   ├── port_scan.py        # Nmap wrapper
│   ├── firewall.py         # iptables / firewalld analysis
│   ├── lynis_scan.py       # Lynis audit parser
│   ├── openscap.py         # oscap XML result parser
│   ├── user_activity.py    # History / sudo / credential checks
│   ├── web_scan.py         # OWASP ZAP integration
│   ├── ssl_scan.py         # testssl.sh wrapper
│   ├── privesc.py          # SUID, sudoers, capabilities, PATH
│   ├── file_exposure.py    # Sensitive file finder
│   └── anomaly.py          # Process, login, network anomalies
├── report/
│   ├── console.py          # Rich terminal output
│   ├── generator.py        # Multi-format file writer + folder management
│   └── templates/
│       ├── report.html.j2  # Interactive HTML dashboard template
│       └── report.txt.j2   # Plain-text report template
├── scheduler/
│   └── cron.py             # python-crontab cron job management
└── utils/
    ├── remote.py           # Executor protocol, LocalExecutor, RemoteExecutor
    ├── targets.py          # targets.txt parser → TargetSpec list
    ├── shell.py            # Local subprocess helpers
    └── logger.py           # Structured logging setup

scripts/
├── install_tools.sh        # System tool installer (RHEL/Rocky)
├── setup_vulnerable.sh     # Vulnerable lab provisioning script
└── entrypoint_target.sh    # Docker entrypoint for the target container

docs/
├── index.md                # Overview and quick-start
├── installation.md         # Docker + native setup
├── usage.md                # Full CLI reference with examples
├── configuration.md        # config.yaml field reference
├── architecture.md         # Design, data model, executor pattern
├── modules.md              # Per-module documentation
├── remote-scanning.md      # SSH remote scanning guide
├── vulnerable-lab.md       # Lab setup + planted vulnerability list
├── report-formats.md       # JSON schema, CSV fields, HTML features
└── development.md          # Dev setup, testing, adding modules

tests/
├── test_config.py          # Config loading
├── test_engine.py          # Engine orchestration
├── test_finding.py         # Finding dataclass
├── test_remote.py          # Executor, targets parser, engine remote mode
├── test_report.py          # Report generation + folder structure
├── test_scanners_unit.py   # Scanner module unit tests (executor mocking)
└── test_shell_utils.py     # Shell utility helpers
```

---

## Development

```bash
# Set up virtual environment
python -m venv .venv && source .venv/bin/activate

# Install in editable mode with dev extras
pip install -e ".[dev]"

# Run the full test suite (95 tests)
pytest

# Run with coverage report
pytest --cov=linvapt --cov-report=term-missing

# Run a single test file
pytest tests/test_report.py -v
```

### Adding a New Scanner Module

1. Create `linvapt/scanner/my_scanner.py` subclassing `BaseScanner`
2. Use `self.executor.run_cmd()` / `self.executor.read_file()` for all system access
3. Return a `list[Finding]` from `scan()`
4. Register the module name in `linvapt/engine.py` and `config.py`
5. Add tests in `tests/test_scanners_unit.py` using a mock executor

See [docs/development.md](docs/development.md) for a complete walkthrough with code examples.

---

## Documentation

| Document | Contents |
|---|---|
| [Installation](docs/installation.md) | Docker, native RHEL, prerequisites |
| [Usage](docs/usage.md) | Full CLI reference, all options and examples |
| [Configuration](docs/configuration.md) | Every `config.yaml` field explained |
| [Architecture](docs/architecture.md) | Design decisions, data model, executor pattern |
| [Scanner Modules](docs/modules.md) | Per-module checks, severities, tools |
| [Remote Scanning](docs/remote-scanning.md) | SSH setup, targets.txt format, examples |
| [Vulnerable Lab](docs/vulnerable-lab.md) | Lab setup, all 16+ vulnerabilities |
| [Report Formats](docs/report-formats.md) | HTML, JSON schema, CSV fields |
| [Development](docs/development.md) | Contributing, adding modules, Executor API |

---

## Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.11+ |
| CLI | [Click](https://click.palletsprojects.com/) |
| Terminal UI | [Rich](https://github.com/Textualize/rich) |
| SSH Transport | [Paramiko](https://www.paramiko.org/) |
| Templating | [Jinja2](https://jinja.palletsprojects.com/) |
| Report Charts | [Chart.js](https://www.chartjs.org/) |
| Scheduling | [python-crontab](https://pypi.org/project/python-crontab/) |
| Process Metrics | [psutil](https://psutil.readthedocs.io/) |
| Container Base | [Kali Linux Rolling](https://hub.docker.com/r/kalilinux/kali-rolling) |
| Port Scanning | Nmap |
| System Audit | Lynis |
| Compliance | OpenSCAP |
| Web Testing | OWASP ZAP |
| TLS Analysis | testssl.sh |
| Web Recon | Nikto, Gobuster, WhatWeb |
| Password Testing | Hydra |
| Network Tools | netcat, enum4linux, sslscan |

---

## Severity Levels

| Level | Color | Typical Findings |
|---|---|---|
| **CRITICAL** | 🔴 | Open root SSH, unpatched CVEs, SUID on shell, exposed private keys, anonymous FTP with data |
| **HIGH** | 🟠 | NOPASSWD sudo, dangerous capabilities, world-readable shadow, no DB auth, cryptominer |
| **MEDIUM** | 🟡 | Unnecessary open ports, misconfigured firewall, weak TLS ciphers, backup files in web root |
| **LOW** | 🔵 | Minor hardening gaps, logging inconsistencies, informational service banners |

---

## License

MIT © 2026 — see [LICENSE](LICENSE)

---

<div align="center">
Built for security professionals. Use responsibly and only on systems you own or have explicit permission to test.
</div>
