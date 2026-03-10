# Remote Scanning via SSH

LinVAPT can scan remote hosts over SSH without installing any agent on the target. Commands are executed via `exec_command()` and files are read via SFTP — the same scanner logic runs whether the target is local or remote.

---

## Prerequisites

On the **scanner machine**:
- `paramiko` Python library (installed with LinVAPT)
- Network access to the target on SSH port (default 22)

On the **target host**:
- SSH daemon running (`sshd`)
- Valid credentials (username + password)
- The user account needs sufficient privileges to run scanning commands (root recommended for full coverage)

---

## Targets File Format

Create a plain-text file (e.g., `targets.txt`) with one target per line:

```
# targets.txt
# Lines starting with # are ignored. Blank lines are ignored.
# Format: username@host:password
#          username@host:password:port   (optional custom SSH port)

root@192.168.1.10:toor
admin@192.168.1.11:admin123
sysadmin@10.0.0.5:P@ssw0rd!2024
root@172.28.0.10:toor:2222
```

**Format rules**:
- `username` — SSH login username
- `host` — IP address or hostname
- `password` — SSH password in plaintext
- `port` — (optional) SSH port, defaults to 22

### Security note

The targets file contains plaintext passwords. Protect it:

```bash
chmod 600 targets.txt
# Delete after use
```

---

## Running a Remote Scan

```bash
# Scan all targets with all enabled modules
linvapt scan --all --remote targets.txt

# Scan specific modules only
linvapt scan --module privesc --module user_activity --remote targets.txt

# Remote scan with JSON report
linvapt scan --all --remote targets.txt --format json --output-dir reports/

# Show only HIGH and above
linvapt scan --all --remote targets.txt --min-severity high

# Verbose mode (shows SSH connection events)
linvapt -v scan --all --remote targets.txt
```

---

## Output

### Console

The console output shows a per-target summary table:

```
┌─ Per-Target Summary ──────────────────────────────────────────┐
│ Host             CRITICAL  HIGH  MEDIUM  LOW  Total           │
│ 192.168.1.10        4       8      12    3      27            │
│ 192.168.1.11        2       5       9    1      17            │
└───────────────────────────────────────────────────────────────┘
```

Findings are then listed for all targets. Each finding includes the hostname in its evidence and tags:

```
[host:192.168.1.10] find / -perm -4000: /usr/bin/python3 (SUID, GTFOBins)
```

Tags automatically include `host:<hostname>` for every finding from a remote scan.

### Reports

Report files include a `target` field per finding in JSON output:

```json
{
  "title": "Dangerous SUID binary: /usr/bin/python3",
  "severity": "CRITICAL",
  "evidence": "[192.168.1.10] find / -perm -4000: /usr/bin/python3",
  "tags": ["host:192.168.1.10", "suid", "gtfobins", "privesc"],
  ...
}
```

---

## Module Coverage in Remote Mode

All 10 scanner modules work in remote mode, but coverage depends on what tools and services exist on the target:

| Module | Remote Compatible | Notes |
|--------|-------------------|-------|
| port_scan | ✅ | nmap must be on the target |
| firewall | ✅ | firewall-cmd or iptables on target |
| lynis | ✅ | lynis must be on the target |
| openscap | ✅ | oscap + SSG must be on the target |
| user_activity | ✅ | No tools needed — reads history/log files |
| web_scan | ⚠️ | ZAP runs on scanner, scans target's web port |
| ssl_scan | ✅ | testssl.sh runs on target |
| privesc | ✅ | Uses find, getcap (standard tools) |
| file_exposure | ✅ | Reads files via SFTP |
| anomaly | ✅ | Uses ps, ss, find, log files |

---

## Lab Usage

The vulnerable Docker container is designed for remote scan testing:

```bash
# 1. Start the lab
docker compose up -d target

# 2. Verify SSH access
ssh -p 2222 root@localhost  # password: toor

# 3. Create targets file
echo "root@172.28.0.10:toor" > targets.txt

# 4. Scan from inside the scanner container (direct network access)
docker compose run --rm scanner linvapt scan --all --remote targets.txt

# 5. Or scan from the host via the forwarded port
echo "root@localhost:toor:2222" > targets_host.txt
linvapt scan --all --remote targets_host.txt
```

---

## Troubleshooting

**SSH connection refused**:
- Verify sshd is running on the target: `systemctl status sshd`
- Check port: `ss -tlnp | grep :22`
- Verify firewall: `firewall-cmd --list-services | grep ssh`

**Authentication failure**:
- Confirm password in targets.txt is correct
- Ensure `PasswordAuthentication yes` in `/etc/ssh/sshd_config`

**Permission denied on scan commands**:
- Use root or a user with sudo access for full coverage
- Some modules (port scan, privesc) need root for complete results

**Module skipped on remote target**:
- The required tool (nmap, lynis, etc.) is not installed on the target
- Install it natively or use the `Dockerfile.target` as a model
