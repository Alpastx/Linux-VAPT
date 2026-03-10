# LinVAPT — Rocky Linux 9 (RHEL-compatible) Security Scanner
# Rocky Linux 9 is binary-compatible with RHEL 9

FROM rockylinux:9

LABEL maintainer="Palash"
LABEL description="LinVAPT: Linux VAPT Security Scanner"

# ── System update and base tools ────────────────────────────────────────────
RUN dnf update -y && dnf install -y \
    # Core utilities
    sudo \
    curl \
    wget \
    git \
    unzip \
    tar \
    gzip \
    which \
    procps-ng \
    net-tools \
    iproute \
    iputils \
    lsof \
    crontabs \
    cronie \
    at \
    # Python
    python3 \
    python3-pip \
    python3-devel \
    # Security scanning tools
    nmap \
    nmap-ncat \
    iptables \
    firewalld \
    # System auditing
    audit \
    auditd \
    # OpenSCAP
    openscap-scanner \
    scap-security-guide \
    # SSL tools
    openssl \
    # Logging
    rsyslog \
    # Build tools (needed for some pip packages)
    gcc \
    libffi-devel \
    # last / lastb
    util-linux \
    # lastb
    sysvinit-tools \
    && dnf clean all

# ── Lynis ───────────────────────────────────────────────────────────────────
RUN cd /opt && \
    git clone --depth 1 https://github.com/CISOfy/lynis.git && \
    ln -s /opt/lynis/lynis /usr/local/bin/lynis && \
    chmod +x /opt/lynis/lynis

# ── testssl.sh ───────────────────────────────────────────────────────────────
RUN cd /opt && \
    git clone --depth 1 https://github.com/drwetter/testssl.sh.git && \
    ln -s /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh && \
    chmod +x /opt/testssl.sh/testssl.sh

# ── OWASP ZAP (headless) ─────────────────────────────────────────────────────
# ZAP requires Java
RUN dnf install -y java-17-openjdk-headless && dnf clean all

# Download ZAP stable release
ENV ZAP_VERSION=2.15.0
RUN mkdir -p /opt/zaproxy && \
    curl -fsSL \
    "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
    -o /tmp/zap.tar.gz && \
    tar -xzf /tmp/zap.tar.gz -C /opt/zaproxy --strip-components=1 && \
    rm /tmp/zap.tar.gz && \
    ln -s /opt/zaproxy/zap.sh /usr/local/bin/zap.sh

# ── Python dependencies ──────────────────────────────────────────────────────
WORKDIR /opt/linvapt

# Copy requirements first for layer caching
COPY pyproject.toml ./
RUN pip3 install --no-cache-dir \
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
    requests>=2.31 \
    pytest>=8.0 \
    pytest-mock>=3.12

# ── Copy application source ───────────────────────────────────────────────────
COPY . .

# Install linvapt as editable package
RUN pip3 install --no-cache-dir -e .

# ── Create directories ────────────────────────────────────────────────────────
RUN mkdir -p /opt/linvapt/reports /var/log/linvapt

# ── Firewalld and auditd setup ────────────────────────────────────────────────
RUN systemctl enable firewalld 2>/dev/null || true && \
    systemctl enable auditd 2>/dev/null || true

# ── Environment ───────────────────────────────────────────────────────────────
ENV PYTHONUNBUFFERED=1
ENV LINVAPT_CONFIG=/opt/linvapt/config.yaml

# Default working directory
WORKDIR /opt/linvapt

CMD ["linvapt", "--help"]
