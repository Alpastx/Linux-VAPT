# Installation

LinVAPT can be run in two ways: inside a Docker container (recommended for portability and reproducibility) or natively on a RHEL-compatible system.

---

## Option 1: Docker (Recommended)

Docker is the easiest method. It provides a pre-configured Rocky Linux 9 environment with all security tools pre-installed.

### Prerequisites

- Docker Engine 24+ and Docker Compose v2
- Sufficient disk space (~3 GB for images)

### Steps

```bash
# Clone or extract the project
cd /path/to/Linux-VAPT

# Build the scanner image (first time takes ~5–10 minutes)
docker compose build scanner

# Verify the installation
docker compose run --rm scanner linvapt --version
docker compose run --rm scanner linvapt scan --list-modules
```

### Running scans

```bash
# Full local scan (inside the container)
docker compose run --rm scanner linvapt scan --all

# Specific modules only
docker compose run --rm scanner linvapt scan --module privesc --module user_activity

# Remote scan (see remote-scanning.md for details)
docker compose run --rm scanner linvapt scan --all --remote targets.txt
```

Reports are saved to `./reports/` on the host machine (the directory is bind-mounted into the container).

---

## Option 2: Native Installation (RHEL / Rocky Linux)

### Prerequisites

- RHEL 9, Rocky Linux 9, AlmaLinux 9, or CentOS Stream 9
- Python 3.11+
- Root or sudo access

### Steps

```bash
# 1. Install all system-level security tools
sudo bash scripts/install_tools.sh

# 2. Install the Python package (editable mode for development)
pip3 install -e ".[dev]"

# 3. Verify
linvapt --version
linvapt scan --list-modules
```

The install script installs:
- `nmap` — port scanning
- `lynis` — system hardening audit (from GitHub)
- `openscap-scanner` + `scap-security-guide` — compliance scanning
- `testssl.sh` — SSL/TLS assessment (from GitHub)
- OWASP ZAP — web application testing
- Java 17 (required by ZAP)
- All Python dependencies

### Updating tools

```bash
# Update Lynis
cd /opt/lynis && git pull

# Update testssl.sh
cd /opt/testssl.sh && git pull

# Update the Python package
pip3 install -e . --upgrade
```

---

## Python Dependencies

All Python dependencies are defined in [pyproject.toml](../pyproject.toml):

| Package | Purpose |
|---------|---------|
| `click` | CLI framework |
| `rich` | Console formatting and colour |
| `python-nmap` | nmap XML output parsing |
| `python-owasp-zap-v2.4` | OWASP ZAP REST API client |
| `pandas`, `numpy` | Statistical anomaly detection |
| `jinja2` | Report templates (TXT/HTML) |
| `pyyaml` | config.yaml parsing |
| `python-crontab` | Cron job management |
| `psutil` | System resource monitoring |
| `paramiko` | SSH remote scanning |
| `requests` | HTTP requests |
| `pytest` | Test framework (dev) |

---

## Verifying Installation

```bash
# Check all modules are available
linvapt scan --list-modules

# Run a quick local scan (no external tools needed)
linvapt scan --module user_activity --no-report

# Check config is loaded correctly
linvapt --config config.yaml scan --list-modules
```
