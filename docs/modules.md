# Scanner Modules Reference

LinVAPT has 10 scanner modules. Each module is independent and can be run individually or in any combination.

---

## 1. Port Scanner (`port_scan`)

**Tool**: nmap  
**Category**: Network

Scans the target host for open ports and running services using nmap with service version detection. Identifies known-risky ports and generates findings for each one, along with a complete port inventory.

**What it checks**:
- All open TCP ports using `nmap -sV --open`
- Identifies 26 risky port types (FTP, Telnet, SMB, Redis, MongoDB, etc.)
- Service and version fingerprinting
- Cross-references against a built-in risky-port database

**Key findings**:
| Port | Severity | Reason |
|------|----------|--------|
| 23 (Telnet) | CRITICAL | Unencrypted remote shell |
| 6379 (Redis) | CRITICAL | Often unauthenticated |
| 9200 (Elasticsearch) | CRITICAL | Often unauthenticated |
| 27017 (MongoDB) | CRITICAL | Often unauthenticated |
| 445 (SMB) | HIGH | Ransomware vector |
| 3306 (MySQL) | HIGH | Database exposed |
| 21 (FTP) | HIGH | Unencrypted |

**Configuration**: `scan.target`, `scan.nmap_intensity`, `scan.scanner_timeout`

---

## 2. Firewall Scanner (`firewall`)

**Tools**: firewall-cmd, iptables, systemctl  
**Category**: Firewall

Analyses the firewall configuration for weaknesses, misconfigured rules, and missing protections.

**What it checks**:
- **firewalld**: service running status, default zone (flags `trusted`), risky services exposed in zones
- **iptables**: default ACCEPT policy on INPUT/FORWARD chains, permissive ACCEPT rules
- Firewalld enabled at boot via systemctl

**Key findings**:
- `firewalld is not running` → CRITICAL
- `No firewall management tool detected` → CRITICAL
- `Default zone is 'trusted'` → HIGH
- `INPUT chain has default ACCEPT policy` → HIGH
- Risky services in zones (telnet, ftp, redis) → HIGH

---

## 3. Lynis System Audit (`lynis`)

**Tool**: lynis  
**Category**: System Audit

Runs the Lynis security auditing tool and parses its output for warnings, suggestions, and the hardening index score.

**What it checks**:
- System hardening benchmarks (CIS, DISA)
- Software security settings
- Filesystem permissions
- Authentication configuration
- Logging and auditing setup
- Parses `/var/log/lynis-report.dat` (primary) or `/var/log/lynis.log` (fallback)

**Hardening index thresholds**:
| Score | Severity |
|-------|----------|
| < 40 | CRITICAL |
| 40–54 | HIGH |
| 55–69 | MEDIUM |
| ≥ 70 | No finding |

---

## 4. OpenSCAP Compliance Scanner (`openscap`)

**Tool**: oscap, scap-security-guide  
**Category**: Compliance

Runs an XCCDF evaluation using the SCAP Security Guide profiles for RHEL. Identifies failed compliance rules and any associated CVEs.

**What it checks**:
- CIS Benchmark Level 1 (preferred)
- DISA STIG for RHEL
- PCI-DSS profile
- All XCCDF `fail` and `error` rules
- CVE associations from XCCDF ident elements

**Note**: Disabled by default (`openscap: false`) because it is resource-intensive and requires `scap-security-guide` installed.

---

## 5. User Activity Scanner (`user_activity`)

**Tools**: bash history files, log files, lastb  
**Category**: User Activity

Analyses user command history, authentication logs, and stored credential files for security risks.

**What it checks**:
- **Bash history** (`~/.bash_history`, `~/.zsh_history`) for risky patterns:
  - `curl/wget | bash` (remote code execution)
  - `chmod 777` (dangerous permissions)
  - `base64 -d | bash` (obfuscated payload)
  - Netcat reverse shells (`nc -e /bin/bash`)
  - `sudo su` / `sudo bash` (root shell escalation)
  - Cleartext passwords in commands
  - `history -c` / `unset HISTFILE` (history tampering)
- **Sudo logs** (`/var/log/secure`, `/var/log/auth.log`):
  - Privilege escalation to root
  - Multiple failed sudo attempts (brute-force)
- **Credential files**: `.netrc`, `.pgpass`, `.aws/credentials`, `.my.cnf`, SSH private keys
- **SSH authorized_keys**: flags root's keys and unusually large key sets
- **lastb** output: failed login attempts

---

## 6. Web Application Scanner (`web_scan`)

**Tool**: OWASP ZAP  
**Category**: Web Security

Drives OWASP ZAP in headless/daemon mode via its REST API. Spiders and actively scans a web application for common vulnerabilities.

**What it checks**:
- XSS (Cross-Site Scripting)
- SQL Injection
- Path traversal
- Insecure HTTP headers
- Exposed sensitive files
- CSRF vulnerabilities
- Many more OWASP Top 10 issues

**Prerequisites**: ZAP must be running in daemon mode. Enable with `docker compose --profile web-scan up -d zap`.

**Configuration**: `web.target_url`, `web.zap_api_key`, `web.zap_address`

---

## 7. SSL/TLS Scanner (`ssl_scan`)

**Tool**: testssl.sh  
**Category**: SSL/TLS

Runs testssl.sh against a target host and parses its JSON output to identify weak ciphers, outdated protocols, certificate issues, and known SSL/TLS vulnerabilities.

**What it checks**:
- Protocol support (SSLv2, SSLv3, TLS 1.0, TLS 1.1 — all flagged)
- Known vulnerabilities: HEARTBLEED, POODLE, BEAST, CRIME, DROWN, LOGJAM, FREAK, ROBOT, SWEET32
- Certificate validity, expiry, chain of trust
- Weak cipher suites (RC4, 3DES, EXPORT)
- DH key size (< 2048 bits flagged)

**Configuration**: `ssl.target` (format: `host:port`)

---

## 8. Privilege Escalation Scanner (`privesc`)

**Tools**: find, getcap, sudo, filesystem reads  
**Category**: Privilege Escalation

Identifies common local privilege escalation vectors.

**What it checks**:
- **SUID/SGID binaries**: runs `find / -perm -4000` and cross-references against the GTFOBins list (100+ known-exploitable binaries)
- **Sudoers**: parses `/etc/sudoers` and `/etc/sudoers.d/*` for NOPASSWD:ALL, ALL:ALL, wildcards, root-shell rules
- **PATH hijacking**: detects writable directories appearing before system dirs in `$PATH`, and presence of `.` in PATH
- **World-writable files**: finds world-writable files in `/etc`, `/bin`, `/usr/bin`
- **World-writable directories**: temp dirs without the sticky bit
- **Writable cron paths**: cron directories/files writable by current user
- **Linux capabilities**: `getcap -r /` to find dangerous capabilities (cap_setuid, cap_sys_admin, etc.)

**Key GTFOBins detected**: bash, python3, perl, vim, find, nmap, awk, less, dd, curl, nc, docker

---

## 9. File Exposure Scanner (`file_exposure`)

**Tools**: find, filesystem reads  
**Category**: File Exposure

Scans for sensitive files in common locations and checks file permissions.

**What it checks**:
- **Sensitive file types**: `.sql` dumps, `.bak`/`.orig` config backups, `.pem`/`.key` private keys, `.env` files, `wp-config.php`, AWS credential files
- **Critical file permissions**: `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/sudoers`, `/etc/ssh/sshd_config`
- **World-readable sensitive files**: `/etc/shadow`, `/root/.ssh/id_rsa`
- **Hardcoded credentials in config files**: regex patterns for `password=`, API keys, `SECRET_KEY`, database URLs, embedded private keys

**Scan roots**: `/var/www`, `/srv/www`, `/opt`, `/home`, `/root`, `/tmp`, `/etc`

---

## 10. Anomaly Detector (`anomaly`)

**Tools**: last, lastb, ss/netstat, ps, find, filesystem reads  
**Category**: Anomaly Detection

Detects behavioural and structural anomalies that may indicate compromise or misconfiguration.

**What it checks**:
- **Login anomalies**: root logins from remote IPs, root logins at odd hours (11pm–5am), multiple failed root login attempts
- **Resource usage**: processes with CPU > threshold (default 80%) or memory > threshold (default 50%) that are not in the whitelist
- **System memory**: flags overall memory > 90%
- **Network activity**: established connections to non-standard ports (unexpected outbound)
- **Suspicious processes**: cryptominer names (xmrig, minerd), netcat reverse shells, Python reverse shell patterns, socat pipes
- **Cron anomalies**: cron jobs containing `curl|bash`, `wget|bash`, base64 decode pipes, executables in `/tmp`
- **Executables in /tmp**: any executable files in `/tmp`, `/var/tmp`, `/dev/shm`
