#!/usr/bin/env bash
# LinVAPT — Native security tool installer
# Supports: Kali Linux / Debian / Ubuntu  AND  RHEL / Rocky Linux / AlmaLinux
#
# Run as root: sudo bash scripts/install_tools.sh

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${GREEN}[+]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
log_error() { echo -e "${RED}[-]${NC} $*"; }
log_step()  { echo -e "\n${BLUE}━━ $* ━━${NC}"; }

if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root (sudo)."
    exit 1
fi

# ── Detect package manager ────────────────────────────────────────────────────
if command -v apt-get &>/dev/null; then
    DISTRO_FAMILY="debian"
    log_info "Detected Debian/Ubuntu/Kali — using apt-get"
elif command -v dnf &>/dev/null; then
    DISTRO_FAMILY="rhel"
    PKG="dnf"
    log_info "Detected RHEL/Rocky/AlmaLinux — using dnf"
elif command -v yum &>/dev/null; then
    DISTRO_FAMILY="rhel"
    PKG="yum"
    log_info "Detected older RHEL/CentOS — using yum"
else
    log_error "No supported package manager found (apt-get / dnf / yum)."
    exit 1
fi

# ── Helper: install packages ──────────────────────────────────────────────────
pkg_install() {
    if [[ "$DISTRO_FAMILY" == "debian" ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
    else
        $PKG install -y "$@"
    fi
}

# ── Update system ─────────────────────────────────────────────────────────────
log_step "System Update"
if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    apt-get update && apt-get upgrade -y
else
    $PKG update -y
fi

# ── Base utilities ─────────────────────────────────────────────────────────────
log_step "Base Utilities"
if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    pkg_install \
        sudo curl wget git unzip tar gzip \
        procps net-tools iproute2 iputils-ping lsof \
        cron at util-linux \
        python3 python3-pip python3-dev \
        gcc libffi-dev openssl \
        auditd audispd-plugins \
        iptables nftables \
        rsyslog
else
    pkg_install \
        sudo curl wget git unzip tar gzip which \
        procps-ng net-tools iproute iputils lsof \
        crontabs cronie at util-linux \
        python3 python3-pip python3-devel \
        gcc libffi-devel openssl \
        audit auditd \
        iptables firewalld \
        rsyslog
fi

# ── Nmap ───────────────────────────────────────────────────────────────────────
log_step "Nmap"
pkg_install nmap && log_info "nmap installed." || log_warn "nmap install failed."

# ── Lynis ─────────────────────────────────────────────────────────────────────
log_step "Lynis"
if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    # Kali / Debian — lynis is in the repos
    pkg_install lynis && log_info "lynis installed." || {
        log_warn "lynis not in repos — cloning from GitHub..."
        git clone --depth 1 https://github.com/CISOfy/lynis.git /opt/lynis
        ln -sf /opt/lynis/lynis /usr/local/bin/lynis
        chmod +x /opt/lynis/lynis
    }
else
    if ! command -v lynis &>/dev/null; then
        log_info "Cloning Lynis from GitHub..."
        git clone --depth 1 https://github.com/CISOfy/lynis.git /opt/lynis
        ln -sf /opt/lynis/lynis /usr/local/bin/lynis
        chmod +x /opt/lynis/lynis
    else
        log_info "lynis already installed."
    fi
fi

# ── testssl.sh ────────────────────────────────────────────────────────────────
log_step "testssl.sh"
if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    # Kali ships testssl.sh as a package
    pkg_install testssl.sh && log_info "testssl.sh installed." || {
        log_warn "testssl.sh not in repos — cloning from GitHub..."
        git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh
        ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh
        chmod +x /opt/testssl.sh/testssl.sh
    }
else
    if ! command -v testssl.sh &>/dev/null; then
        log_info "Cloning testssl.sh from GitHub..."
        git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh
        ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh
        chmod +x /opt/testssl.sh/testssl.sh
    else
        log_info "testssl.sh already installed."
    fi
fi

# ── OpenSCAP ──────────────────────────────────────────────────────────────────
log_step "OpenSCAP"
if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    pkg_install openscap-scanner ssg-base && log_info "OpenSCAP installed." || \
        log_warn "OpenSCAP/SSG not available — openscap module will be skipped."
else
    pkg_install openscap-scanner scap-security-guide && log_info "OpenSCAP installed." || \
        log_warn "OpenSCAP/SSG not available — openscap module will be skipped."
fi

# ── OWASP ZAP ─────────────────────────────────────────────────────────────────
log_step "OWASP ZAP"
if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    # Kali ships zaproxy (includes Java dependency)
    pkg_install zaproxy && {
        ln -sf /usr/share/zaproxy/zap.sh /usr/local/bin/zap.sh 2>/dev/null || \
            ln -sf "$(which zaproxy)" /usr/local/bin/zap.sh 2>/dev/null || true
        log_info "OWASP ZAP installed."
    } || log_warn "zaproxy install failed — web scanning module will be skipped."
else
    ZAP_VERSION="2.15.0"
    if ! command -v zap.sh &>/dev/null; then
        log_info "Installing Java 17 (required by ZAP)..."
        pkg_install java-17-openjdk-headless || log_warn "Java 17 not available."
        log_info "Downloading OWASP ZAP ${ZAP_VERSION}..."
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
fi

# ── Extra Kali tools (Debian family only) ────────────────────────────────────
if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    log_step "Additional Kali VAPT Tools"
    pkg_install \
        nikto gobuster whatweb sslscan \
        enum4linux netcat-traditional \
        dnsutils whois traceroute \
        && log_info "Additional tools installed." || log_warn "Some extra tools failed."
fi

# ── Python dependencies ────────────────────────────────────────────────────────
log_step "Python Dependencies"
PIP_FLAGS="--no-cache-dir"
# Kali/Debian with Python 3.12+ requires --break-system-packages
if python3 -c "import sys; exit(0 if sys.version_info >= (3,12) else 1)" 2>/dev/null; then
    PIP_FLAGS="$PIP_FLAGS --break-system-packages"
fi
pip3 $PIP_FLAGS install \
    "click>=8.1" \
    "rich>=13.0" \
    "python-nmap>=0.7" \
    "python-owasp-zap-v2.4>=0.0.21" \
    "pandas>=2.0" \
    "numpy>=1.26" \
    "jinja2>=3.1" \
    "pyyaml>=6.0" \
    "python-crontab>=3.0" \
    "psutil>=5.9" \
    "requests>=2.31" \
    "paramiko>=3.0"

# ── Enable services (non-Docker systems only) ─────────────────────────────────
log_step "Services"
if command -v systemctl &>/dev/null && systemctl is-system-running &>/dev/null 2>&1; then
    if [[ "$DISTRO_FAMILY" == "rhel" ]]; then
        systemctl enable --now firewalld  || log_warn "Could not start firewalld."
    fi
    systemctl enable --now auditd     || log_warn "Could not start auditd."
    systemctl enable --now rsyslog    || log_warn "Could not start rsyslog."
else
    log_warn "systemd not active (container?) — skipping service enablement."
fi

# ── Create directories ─────────────────────────────────────────────────────────
mkdir -p /var/log/linvapt

# ── Install linvapt package ────────────────────────────────────────────────────
log_step "LinVAPT Package"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
if [[ -f "${PROJECT_ROOT}/pyproject.toml" ]]; then
    pip3 $PIP_FLAGS install -e "${PROJECT_ROOT}"
    log_info "linvapt installed from ${PROJECT_ROOT}"
else
    log_warn "pyproject.toml not found at ${PROJECT_ROOT} — skipping linvapt install."
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║     LinVAPT Installation Complete!       ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
echo ""
echo "  Full scan:         linvapt scan --all"
echo "  Specific module:   linvapt scan --module port_scan"
echo "  List modules:      linvapt scan --list-modules"
echo "  View reports:      linvapt report --list"
echo "  HTML report:       linvapt report --html reports/<folder>/"
echo ""
