#!/usr/bin/env bash
# LinVAPT — Native tool installation script for RHEL / Rocky Linux
# Run as root: sudo bash scripts/install_tools.sh

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { echo -e "${GREEN}[+]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
log_error() { echo -e "${RED}[-]${NC} $*"; }

if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root."
    exit 1
fi

# Detect package manager
if command -v dnf &>/dev/null; then
    PKG="dnf"
elif command -v yum &>/dev/null; then
    PKG="yum"
else
    log_error "Neither dnf nor yum found. This script is for RHEL-based systems."
    exit 1
fi

log_info "Updating system..."
$PKG update -y

log_info "Installing base tools..."
$PKG install -y \
    curl wget git unzip tar gzip which \
    procps-ng net-tools iproute iputils lsof \
    crontabs cronie at \
    python3 python3-pip python3-devel \
    gcc libffi-devel \
    audit auditd \
    openssl \
    rsyslog \
    iptables firewalld \
    util-linux

# ── Nmap ──────────────────────────────────────────────────────────────────────
log_info "Installing nmap..."
$PKG install -y nmap nmap-ncat || log_warn "nmap not found in default repos — try EPEL."

# ── OpenSCAP ─────────────────────────────────────────────────────────────────
log_info "Installing OpenSCAP..."
$PKG install -y openscap-scanner scap-security-guide || \
    log_warn "OpenSCAP/SSG not available — skipping."

# ── Lynis ─────────────────────────────────────────────────────────────────────
if ! command -v lynis &>/dev/null; then
    log_info "Installing Lynis from GitHub..."
    cd /opt
    git clone --depth 1 https://github.com/CISOfy/lynis.git
    ln -sf /opt/lynis/lynis /usr/local/bin/lynis
    chmod +x /opt/lynis/lynis
    log_info "Lynis installed at /usr/local/bin/lynis"
else
    log_info "Lynis already installed."
fi

# ── testssl.sh ────────────────────────────────────────────────────────────────
if ! command -v testssl.sh &>/dev/null; then
    log_info "Installing testssl.sh from GitHub..."
    cd /opt
    git clone --depth 1 https://github.com/drwetter/testssl.sh.git
    ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh
    chmod +x /opt/testssl.sh/testssl.sh
    log_info "testssl.sh installed at /usr/local/bin/testssl.sh"
else
    log_info "testssl.sh already installed."
fi

# ── Java (required for OWASP ZAP) ────────────────────────────────────────────
log_info "Installing Java 17 for OWASP ZAP..."
$PKG install -y java-17-openjdk-headless || log_warn "Java 17 not available — ZAP may not work."

# ── OWASP ZAP ─────────────────────────────────────────────────────────────────
ZAP_VERSION="2.15.0"
if ! command -v zap.sh &>/dev/null; then
    log_info "Installing OWASP ZAP ${ZAP_VERSION}..."
    mkdir -p /opt/zaproxy
    curl -fsSL \
        "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
        -o /tmp/zap.tar.gz
    tar -xzf /tmp/zap.tar.gz -C /opt/zaproxy --strip-components=1
    rm /tmp/zap.tar.gz
    ln -sf /opt/zaproxy/zap.sh /usr/local/bin/zap.sh
    log_info "OWASP ZAP installed at /usr/local/bin/zap.sh"
else
    log_info "OWASP ZAP already installed."
fi

# ── Python dependencies ────────────────────────────────────────────────────────
log_info "Installing Python dependencies..."
pip3 install --no-cache-dir \
    click>=8.1 \
    rich>=13.0 \
    python-nmap>=0.7 \
    "python-owasp-zap-v2.4>=0.0.21" \
    pandas>=2.0 \
    numpy>=1.26 \
    jinja2>=3.1 \
    pyyaml>=6.0 \
    python-crontab>=3.0 \
    psutil>=5.9 \
    requests>=2.31

# ── Enable services ────────────────────────────────────────────────────────────
log_info "Enabling services..."
systemctl enable --now firewalld  || log_warn "Could not start firewalld."
systemctl enable --now auditd     || log_warn "Could not start auditd."
systemctl enable --now rsyslog    || log_warn "Could not start rsyslog."

# ── Create directories ─────────────────────────────────────────────────────────
mkdir -p /var/log/linvapt

# ── Install linvapt package ────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
if [[ -f "${PROJECT_ROOT}/pyproject.toml" ]]; then
    log_info "Installing linvapt Python package..."
    pip3 install -e "${PROJECT_ROOT}"
else
    log_warn "pyproject.toml not found at ${PROJECT_ROOT} — skip linvapt install."
fi

echo ""
log_info "Installation complete!"
echo ""
echo "  Run a full scan:         linvapt scan --all"
echo "  Run a specific module:   linvapt scan --module port_scan"
echo "  List modules:            linvapt scan --list-modules"
echo "  View reports:            linvapt report --list"
echo ""
