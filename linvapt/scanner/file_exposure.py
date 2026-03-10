from __future__ import annotations

import re

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

SENSITIVE_PATTERNS: list[tuple[str, str, Severity, str]] = [
    ("Database dump files",
     r"\.(sql|dump|bak\.sql)$",
     Severity.CRITICAL,
     "Remove database dumps from public directories. Store in encrypted, restricted locations."),
    ("Configuration backup files",
     r"\.(bak|orig|old|backup|save)$",
     Severity.HIGH,
     "Remove backup config files — they may expose credentials."),
    ("Private key files",
     r"\.(pem|key|p12|pfx)$",
     Severity.CRITICAL,
     "Move private keys to /etc/ssl/private with mode 600."),
    ("Environment files (.env)",
     r"(^|/)\.env(\.\w+)?$",
     Severity.CRITICAL,
     "Remove .env files from public directories. Use secrets management."),
    ("Web app config files",
     r"(config|settings|configuration)\.(php|py|rb|js|json|yaml|yml|ini|conf)$",
     Severity.HIGH,
     "Move config files outside of the web root."),
    ("Log files exposed",
     r"\.log(\.\d+)?$",
     Severity.MEDIUM,
     "Move log files outside of web-accessible directories."),
    ("Password files",
     r"(htpasswd|passwd\.txt|passwords\.(txt|csv|json|yaml))$",
     Severity.CRITICAL,
     "Never store plaintext passwords in files."),
    ("CMS config files",
     r"(wp-config\.php|configuration\.php|LocalSettings\.php|config\.inc\.php)$",
     Severity.HIGH,
     "Protect CMS config files or move outside web root."),
    ("AWS/Cloud credentials",
     r"(credentials|\.aws/credentials|gcloud.*key.*\.json|\.boto)$",
     Severity.CRITICAL,
     "Never expose cloud credentials. Rotate immediately if exposed."),
    ("SSH host keys outside /etc/ssh",
     r"ssh_host_(rsa|dsa|ecdsa|ed25519)_key$",
     Severity.CRITICAL,
     "SSH host keys should only exist in /etc/ssh/. Remove any copies elsewhere."),
]

SCAN_DIRECTORIES = [
    "/var/www", "/srv/www", "/srv/http", "/opt",
    "/home", "/root", "/tmp", "/var/tmp",
]

CRITICAL_PERMISSION_FILES: list[tuple[str, int, str]] = [
    ("/etc/shadow", 0o640, "Shadow password file readable by non-root"),
    ("/etc/gshadow", 0o640, "Group shadow file has loose permissions"),
    ("/etc/passwd", 0o644, "Passwd file more permissive than expected"),
    ("/etc/sudoers", 0o440, "Sudoers file has loose permissions"),
    ("/etc/ssh/sshd_config", 0o600, "SSH daemon config has loose permissions"),
]

CREDENTIAL_REGEX_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(password|passwd|pwd)\s*[=:]\s*['\"]?([^'\"\s\$\{]{4,})", re.I),
     "Possible hardcoded password"),
    (re.compile(r"(api_key|apikey|api-key)\s*[=:]\s*['\"]?([A-Za-z0-9_\-]{16,})", re.I),
     "Possible hardcoded API key"),
    (re.compile(r"(secret|secret_key|secretkey)\s*[=:]\s*['\"]?([^'\"\s\$\{]{8,})", re.I),
     "Possible hardcoded secret"),
    (re.compile(r"(aws_secret_access_key|aws_access_key_id)\s*[=:]\s*['\"]?(\w+)", re.I),
     "AWS credentials in file"),
    (re.compile(r"(mysql|postgres|mongodb|redis)://[^:@]+:[^@]+@", re.I),
     "Database connection string with credentials"),
    (re.compile(r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----"),
     "Private key embedded in file"),
]

CONFIG_EXTENSIONS = {".conf", ".cfg", ".ini", ".yaml", ".yml", ".json",
                     ".env", ".php", ".py", ".rb", ".js", ".xml", ".properties"}
MAX_FILE_SIZE_SCAN = 1 * 1024 * 1024  # 1MB


class FileExposureScanner(BaseScanner):
    name = "File Exposure Scanner"
    category = "File Exposure"

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        log.info("[bold]FileExposureScanner[/bold]: scanning for exposed sensitive files")

        findings.extend(self._scan_sensitive_files())
        findings.extend(self._check_critical_permissions())
        findings.extend(self._scan_credentials_in_configs())
        findings.extend(self._check_world_readable_sensitive())

        return findings

    def _scan_sensitive_files(self) -> list[Finding]:
        findings: list[Finding] = []
        for scan_dir in SCAN_DIRECTORIES:
            result = self.executor.run_cmd(
                f"find {scan_dir} -type f -not -path '/proc/*' "
                f"-not -path '/sys/*' 2>/dev/null",
                timeout=30,
            )
            for filepath in result.stdout.splitlines():
                filepath = filepath.strip()
                if not filepath:
                    continue
                filename = filepath.split("/")[-1]
                for description, pattern, severity, remediation in SENSITIVE_PATTERNS:
                    if re.search(pattern, filename, re.I):
                        findings.append(Finding(
                            title=f"Sensitive file found: {filepath}",
                            description=f"{description}\nFile: {filepath}",
                            severity=severity,
                            category=self.category,
                            remediation=remediation,
                            evidence=filepath,
                            tags=["sensitive-file", "exposure"],
                        ))
                        break
        return findings

    def _check_critical_permissions(self) -> list[Finding]:
        findings: list[Finding] = []
        for filepath, max_mode, description in CRITICAL_PERMISSION_FILES:
            stat_info = self.executor.file_stat(filepath)
            if not stat_info:
                continue
            current_mode = stat_info["mode"]
            if current_mode & ~max_mode:
                actual = oct(current_mode)
                expected = oct(max_mode)
                findings.append(Finding(
                    title=f"Loose permissions on {filepath}",
                    description=f"{description}\nCurrent: {actual} | Expected max: {expected}",
                    severity=Severity.HIGH,
                    category=self.category,
                    remediation=f"Fix permissions: `chmod {expected[2:]} {filepath}`",
                    evidence=f"{filepath}: mode={actual}",
                    tags=["permissions", "sensitive-file"],
                ))
        return findings

    def _scan_credentials_in_configs(self) -> list[Finding]:
        findings: list[Finding] = []
        scan_roots = ["/etc", "/var/www", "/opt", "/srv", "/home", "/root"]
        scanned = 0

        for scan_root in scan_roots:
            result = self.executor.run_cmd(
                f"find {scan_root} -type f -size -{MAX_FILE_SIZE_SCAN}c 2>/dev/null",
                timeout=30,
            )
            for filepath in result.stdout.splitlines():
                filepath = filepath.strip()
                if not filepath:
                    continue
                ext = "." + filepath.rsplit(".", 1)[-1].lower() if "." in filepath.split("/")[-1] else ""
                if ext not in CONFIG_EXTENSIONS:
                    continue
                if scanned > 500:
                    break
                content = self.executor.read_file(filepath)
                if not content:
                    continue
                scanned += 1
                for pattern, desc in CREDENTIAL_REGEX_PATTERNS:
                    match = pattern.search(content)
                    if match:
                        line_no = content[:match.start()].count("\n") + 1
                        findings.append(Finding(
                            title=f"Hardcoded credential in {filepath}",
                            description=f"{desc} found at {filepath}:{line_no}",
                            severity=Severity.CRITICAL,
                            category=self.category,
                            remediation="Remove hardcoded credentials. Use environment variables or a secrets manager.",
                            evidence=f"{filepath}:{line_no}: {match.group(0)[:100]}",
                            tags=["hardcoded-credential", "exposure"],
                        ))
                        break
        return findings

    def _check_world_readable_sensitive(self) -> list[Finding]:
        findings: list[Finding] = []
        for path in ["/etc/shadow", "/etc/gshadow", "/root/.bash_history", "/root/.ssh/id_rsa"]:
            stat_info = self.executor.file_stat(path)
            if not stat_info:
                continue
            mode = stat_info["mode"]
            if mode & 0o004:  # world-readable
                findings.append(Finding(
                    title=f"World-readable sensitive file: {path}",
                    description=f"'{path}' is readable by all users.",
                    severity=Severity.CRITICAL,
                    category=self.category,
                    remediation=f"Remove world-read permission: `chmod o-r {path}`",
                    evidence=f"{path}: mode={oct(mode)}",
                    tags=["permissions", "world-readable", "sensitive"],
                ))
        return findings
