# Configuration Reference

LinVAPT is configured via `config.yaml` in the project root. All values have sensible defaults.

---

## Full config.yaml Reference

```yaml
scan:
  # Target IP/hostname for network scans (default: localhost)
  target: "127.0.0.1"

  # Nmap scan intensity: 1 (slow/stealthy) to 5 (fast/aggressive)
  # T3 is the nmap default; T4 is faster but more noisy
  nmap_intensity: 3

  # Per-scanner timeout in seconds (default: 5 minutes)
  # Scanners that exceed this are cancelled and logged as failures
  scanner_timeout: 300

  # Enable/disable individual scanner modules
  # Disabled modules are skipped silently
  modules:
    port_scan: true       # nmap open port/service detection
    firewall: true        # iptables/firewalld rule analysis
    lynis: true           # Lynis system hardening audit
    openscap: false       # OpenSCAP XCCDF compliance scan (resource-intensive)
    user_activity: true   # bash history, sudo logs, credential files
    web_scan: false       # OWASP ZAP web app testing (requires ZAP running)
    ssl_scan: false       # testssl.sh SSL/TLS assessment (requires target with TLS)
    privesc: true         # SUID, sudoers, PATH hijack, capabilities
    file_exposure: true   # sensitive files, hardcoded credentials, permissions
    anomaly: true         # login anomalies, resource spikes, network activity

web:
  # URL for OWASP ZAP to spider and scan
  target_url: "http://localhost:80"
  # ZAP API key (must match the key ZAP is started with)
  zap_api_key: "linvapt-zap-key"
  # Address of the ZAP daemon
  zap_address: "http://localhost:8080"

ssl:
  # Host:port for testssl.sh to scan
  target: "localhost:443"

anomaly:
  # Process names that will NOT be flagged as suspicious even with high resource usage
  process_whitelist:
    - "systemd"
    - "sshd"
    - "crond"
    - "python3"
    - "bash"
    - "sh"

  # CPU percentage above which a non-whitelisted process is flagged
  cpu_threshold: 80.0

  # Memory percentage above which a non-whitelisted process is flagged
  mem_threshold: 50.0

  # TCP/UDP destination ports considered "normal" for outbound connections.
  # Any established connection to a port NOT in this list is flagged.
  allowed_outbound_ports:
    - 22    # SSH
    - 53    # DNS
    - 80    # HTTP
    - 443   # HTTPS
    - 123   # NTP
    - 8080  # HTTP alternate

report:
  # Directory to save generated report files
  # Can be an absolute path or relative to the project root
  output_dir: "reports"

  # Formats to generate: json, csv, txt (any combination)
  formats:
    - json
    - txt
    - csv

  # Minimum severity to include in file reports
  # LOW = include everything; CRITICAL = only critical findings
  min_severity: "LOW"

  # How many recent report sets to keep (0 = keep all)
  keep_last: 0

scheduler:
  # Command that cron jobs will execute
  command: "linvapt scan --all"
  # Log file for scheduled scan output
  log_file: "/var/log/linvapt/scheduled.log"
```

---

## Common Customisations

### Run only high-value modules

```yaml
scan:
  modules:
    port_scan: true
    firewall: true
    lynis: false
    openscap: false
    user_activity: true
    web_scan: false
    ssl_scan: false
    privesc: true
    file_exposure: true
    anomaly: false
```

### Enable web + SSL scanning

```yaml
scan:
  modules:
    web_scan: true
    ssl_scan: true

web:
  target_url: "http://myapp.internal"
  zap_api_key: "my-secret-key"
  zap_address: "http://localhost:8080"

ssl:
  target: "myapp.internal:443"
```

### Adjust anomaly thresholds

```yaml
anomaly:
  cpu_threshold: 60.0        # flag anything over 60% CPU
  mem_threshold: 40.0        # flag anything over 40% memory
  process_whitelist:
    - "systemd"
    - "nginx"
    - "mysqld"
    - "node"
  allowed_outbound_ports:
    - 22
    - 443
    - 5432   # allow PostgreSQL outbound
```

### Save reports to a custom directory

```yaml
report:
  output_dir: "/var/reports/vapt"
  formats:
    - json
  keep_last: 30   # keep only the 30 most recent scans
```

---

## Configuration Priority

Settings are applied in this priority order (highest wins):

1. CLI flags (`--target`, `--format`, `--output-dir`)
2. `config.yaml` values
3. Built-in defaults in `linvapt/config.py`
