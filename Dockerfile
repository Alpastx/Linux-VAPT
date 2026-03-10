# LinVAPT — Kali Linux Rolling Scanner
# Kali Linux ships nmap, lynis, testssl.sh, zaproxy, openscap and more out of the box.

FROM kalilinux/kali-rolling

LABEL maintainer="Palash"
LABEL description="LinVAPT: Linux VAPT Security Scanner (Kali Linux)"

# Suppress interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# ── System update ────────────────────────────────────────────────────────────
RUN apt-get update && apt-get upgrade -y

# ── Base utilities ────────────────────────────────────────────────────────────
RUN apt-get install -y --no-install-recommends \
    sudo \
    curl \
    wget \
    git \
    unzip \
    tar \
    gzip \
    procps \
    net-tools \
    iproute2 \
    iputils-ping \
    lsof \
    cron \
    at \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

# ── Python ────────────────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# ── Security Scanning Tools (pre-packaged in Kali) ───────────────────────────
# nmap            — port & service detection
# lynis           — CIS/hardening audit
# testssl.sh      — SSL/TLS cipher & cert analysis
# openscap-scanner — SCAP compliance & CVE scanning
# ssg-base        — SCAP Security Guide content
# auditd          — Linux audit daemon + logs
# iptables        — firewall rule inspection
# nftables        — modern firewall inspection
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    lynis \
    testssl.sh \
    openscap-scanner \
    ssg-base \
    auditd \
    audispd-plugins \
    iptables \
    nftables \
    && rm -rf /var/lib/apt/lists/*

# ── OWASP ZAP (from Kali repos — includes Java dependency) ───────────────────
# zaproxy is available in kali-rolling; installs to /usr/share/zaproxy/
RUN apt-get update && apt-get install -y --no-install-recommends \
    zaproxy \
    && rm -rf /var/lib/apt/lists/*

# Create zap.sh symlink for compatibility with scanner module
RUN ln -sf /usr/share/zaproxy/zap.sh /usr/local/bin/zap.sh 2>/dev/null || \
    ln -sf "$(which zaproxy)" /usr/local/bin/zap.sh 2>/dev/null || true

# ── Extra Kali tools useful for VAPT ─────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    nikto \
    gobuster \
    whatweb \
    sslscan \
    enum4linux \
    hydra \
    netcat-traditional \
    dnsutils \
    whois \
    traceroute \
    && rm -rf /var/lib/apt/lists/*

# ── Python dependencies ───────────────────────────────────────────────────────
# --break-system-packages required on Kali (Python 3.12+ / PEP 668)
WORKDIR /opt/linvapt

COPY pyproject.toml ./
RUN pip3 install --no-cache-dir --break-system-packages \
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
    "paramiko>=3.0" \
    "pytest>=8.0" \
    "pytest-mock>=3.12"

# ── Copy application source ───────────────────────────────────────────────────
COPY . .

# Install linvapt as editable package
RUN pip3 install --no-cache-dir --break-system-packages -e .

# ── Create report and log directories ────────────────────────────────────────
RUN mkdir -p /opt/linvapt/reports /var/log/linvapt

# ── Environment ───────────────────────────────────────────────────────────────
ENV PYTHONUNBUFFERED=1
ENV LINVAPT_CONFIG=/opt/linvapt/config.yaml
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

WORKDIR /opt/linvapt

CMD ["linvapt", "--help"]
