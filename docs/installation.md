# Installation

LinVAPT can be run in two ways: inside a Docker container (recommended) or natively on any supported Linux system.

---

## Option 1: Docker (Recommended)

Docker is the easiest method. The scanner container is based on **Kali Linux Rolling**, which ships every security tool LinVAPT needs — nmap, lynis, testssl.sh, zaproxy, openscap, nikto, gobuster, hydra and more — directly from the Kali apt repositories. No manual tool installation required.

### Prerequisites

- Docker Engine 24+ and Docker Compose v2
- Sufficient disk space (~4–5 GB for Kali image + tools)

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

## Option 2: Native Installation

The install script auto-detects your package manager and installs the correct tools.

### Supported platforms

| Platform | Package Manager | Notes |
|---|---|---|
| Kali Linux | apt-get | All tools available in repos — recommended |
| Debian / Ubuntu | apt-get | Most tools available; ZAP downloaded from GitHub |
| RHEL 9 / Rocky / AlmaLinux | dnf | Lynis and testssl.sh cloned from GitHub |
| CentOS Stream 9 | dnf | Same as RHEL |

### Prerequisites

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

The install script handles:

**Kali / Debian:**
- `nmap`, `lynis`, `testssl.sh`, `zaproxy`, `openscap-scanner` via apt
- Extra Kali tools: nikto, gobuster, whatweb, sslscan, hydra, enum4linux

**RHEL / Rocky:**
- `nmap`, `openscap-scanner` via dnf
- `lynis`, `testssl.sh` cloned from GitHub
- OWASP ZAP downloaded from GitHub releases
- Java 17 installed for ZAP

### Updating tools

```bash
# Update Lynis (if installed from GitHub)
cd /opt/lynis && git pull

# Update testssl.sh (if installed from GitHub)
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
