# LinVAPT — Linux Security Scanner for VAPT

**LinVAPT** is a modular, command-line vulnerability assessment and penetration testing (VAPT) scanner for Linux systems. The Docker container runs on **Kali Linux** (which ships all security tools pre-installed) and can scan any Linux target locally or over SSH.

It detects security threats, analyses system configurations, and generates detailed security reports. Scans can be run locally on the host system or remotely over SSH against multiple targets simultaneously.

---

## Documentation Index

| Document | Description |
|----------|-------------|
| [installation.md](installation.md) | How to install LinVAPT via Docker or natively on RHEL |
| [usage.md](usage.md) | Full CLI reference with examples for all subcommands |
| [configuration.md](configuration.md) | config.yaml reference — all options explained |
| [architecture.md](architecture.md) | Module design, executor pattern, data flow diagrams |
| [modules.md](modules.md) | Detailed reference for each of the 10 scanner modules |
| [remote-scanning.md](remote-scanning.md) | SSH remote mode — targets file format, setup, examples |
| [vulnerable-lab.md](vulnerable-lab.md) | Attack lab container — planted vulnerabilities and expected findings |
| [report-formats.md](report-formats.md) | JSON / CSV / TXT report structure and field reference |
| [development.md](development.md) | How to add new scanners, run tests, project structure |

---

## Quick Start

### Docker (recommended)

```bash
# Build the scanner image
docker compose build scanner

# Run a full local scan inside the container
docker compose run --rm scanner linvapt scan --all

# Start the vulnerable lab target
docker compose up -d target

# Remote scan against the lab target
echo "root@172.28.0.10:toor" > targets.txt
docker compose run --rm scanner linvapt scan --all --remote targets.txt
```

### Native (Kali / Debian / RHEL)

```bash
sudo bash scripts/install_tools.sh   # auto-detects apt or dnf
pip install -e ".[dev]"
linvapt scan --all
```

---

## Key Features

- **10 scanner modules**: port scanning, firewall analysis, system hardening, compliance, user activity, web security, SSL/TLS, privilege escalation, file exposure, and anomaly detection
- **Local and remote scanning**: run directly on the host or SSH into multiple remote targets from a single `targets.txt` file
- **Severity categorisation**: CRITICAL / HIGH / MEDIUM / LOW with colour-coded console output
- **Multiple report formats**: JSON, CSV, and plain-text (Jinja2 templates)
- **Automated scheduling**: daily/weekly/monthly cron jobs via `linvapt schedule`
- **Vulnerable lab**: a pre-built Docker container with 16+ intentional vulnerabilities for testing and training

---

## Severity Levels

| Level | Meaning | Examples |
|-------|---------|---------|
| CRITICAL | Immediate risk of compromise | Open root SSH, SUID on bash, unauthenticated Redis |
| HIGH | Significant security weakness | NOPASSWD sudo, world-readable shadow, weak FTP |
| MEDIUM | Moderate risk requiring attention | Misconfigured firewall, weak TLS ciphers |
| LOW | Minor hardening recommendations | Logging gaps, minor misconfigurations |
