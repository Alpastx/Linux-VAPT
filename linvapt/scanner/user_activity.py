from __future__ import annotations

import re

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

RISKY_HISTORY_PATTERNS: list[tuple[re.Pattern, str, Severity, str]] = [
    (re.compile(r"curl.+\|.*(bash|sh)", re.I),
     "curl piped to shell — potential remote code execution", Severity.CRITICAL,
     "Never pipe curl output directly to a shell."),
    (re.compile(r"wget.+\|.*(bash|sh)", re.I),
     "wget piped to shell — potential remote code execution", Severity.CRITICAL,
     "Never pipe wget output directly to a shell."),
    (re.compile(r"\bchmod\s+777\b", re.I),
     "chmod 777 — sets world-writable/executable permissions", Severity.HIGH,
     "Avoid chmod 777. Use the minimum required permissions."),
    (re.compile(r"\bsudo\s+su\b|\bsudo\s+-i\b|\bsudo\s+bash\b|\bsudo\s+sh\b"),
     "Direct root shell obtained via sudo", Severity.HIGH,
     "Avoid using 'sudo su' or 'sudo bash'."),
    (re.compile(r"base64\s+-d.*\|.*(bash|sh|python|perl|ruby)", re.I),
     "Base64-decoded payload executed — possible obfuscated malware", Severity.CRITICAL,
     "Investigate immediately."),
    (re.compile(r"(--password|--passwd|-p\s*['\"]?\w+['\"]?)\s+\S+", re.I),
     "Possible plaintext password in command", Severity.HIGH,
     "Avoid passing passwords on the command line."),
    (re.compile(r"nc\s+(-e|-c)|\bncat\s+(-e|-c)", re.I),
     "Netcat reverse/bind shell options used", Severity.CRITICAL,
     "Investigate immediately — this is a common backdoor/reverse-shell pattern."),
    (re.compile(r"python[23]?\s+-c\s+['\"]import\s+socket", re.I),
     "Python socket reverse shell pattern in history", Severity.CRITICAL,
     "Investigate immediately."),
    (re.compile(r"/etc/shadow", re.I),
     "Access to /etc/shadow in history", Severity.HIGH,
     "Ensure only root can read /etc/shadow."),
    (re.compile(r"history\s+-c|unset\s+HISTFILE|export\s+HISTSIZE=0", re.I),
     "Attempt to clear or disable bash history", Severity.HIGH,
     "Ensure audit logging is enabled via auditd."),
]

CREDENTIAL_PATHS = [
    ("~/.netrc", Severity.HIGH, "Plaintext credentials stored in ~/.netrc"),
    ("~/.pgpass", Severity.HIGH, "PostgreSQL plaintext credentials in ~/.pgpass"),
    ("~/.my.cnf", Severity.MEDIUM, "MySQL credentials stored in ~/.my.cnf"),
    ("~/.aws/credentials", Severity.HIGH, "AWS credentials file found"),
    ("~/.ssh/id_rsa", Severity.MEDIUM, "SSH private key found"),
    ("~/.ssh/id_ecdsa", Severity.MEDIUM, "SSH private key found"),
    ("~/.ssh/id_ed25519", Severity.MEDIUM, "SSH private key found"),
    ("~/.docker/config.json", Severity.MEDIUM, "Docker registry credentials found"),
]


class UserActivityScanner(BaseScanner):
    name = "User Activity Scanner"
    category = "User Activity"

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        log.info("[bold]UserActivityScanner[/bold]: analysing user activity")

        findings.extend(self._scan_bash_histories())
        findings.extend(self._check_sudo_logs())
        findings.extend(self._check_credential_files())
        findings.extend(self._check_ssh_authorized_keys())
        findings.extend(self._check_failed_logins())

        return findings

    def _scan_bash_histories(self) -> list[Finding]:
        findings: list[Finding] = []

        # Collect history file paths across all users
        history_paths: list[str] = []
        for user_home in self._list_user_homes():
            for hist_name in [".bash_history", ".zsh_history", ".sh_history"]:
                p = f"{user_home}/{hist_name}"
                if self.executor.file_exists(p):
                    history_paths.append(p)

        for history_file in history_paths:
            content = self.executor.read_file(history_file)
            if not content:
                continue
            for lineno, line in enumerate(content.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for pattern, description, severity, remediation in RISKY_HISTORY_PATTERNS:
                    if pattern.search(stripped):
                        findings.append(Finding(
                            title=f"Risky command in history: {description}",
                            description=f"Found in {history_file}:{lineno}\n{description}",
                            severity=severity,
                            category=self.category,
                            remediation=remediation,
                            evidence=f"{history_file}:{lineno}: {stripped[:200]}",
                            tags=["bash-history", "command"],
                        ))
                        break
        return findings

    def _check_sudo_logs(self) -> list[Finding]:
        findings: list[Finding] = []
        for log_path in ["/var/log/secure", "/var/log/auth.log", "/var/log/audit/audit.log"]:
            content = self.executor.read_file(log_path)
            if not content:
                continue

            root_sudo = re.findall(r"sudo:\s+(\w+)\s+:.*USER=root.*COMMAND=(.*)", content)
            failed_sudo = re.findall(
                r"sudo:\s+(\w+)\s+:.*(?:authentication failure|incorrect password|3 incorrect)", content
            )

            if root_sudo:
                users = list({u for u, _ in root_sudo})
                cmds = list({c.strip() for _, c in root_sudo})[:10]
                findings.append(Finding(
                    title=f"Sudo privilege escalation to root detected ({len(root_sudo)} events)",
                    description=f"Users: {', '.join(users)}\nCommands: {', '.join(cmds)}",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    remediation="Review sudo logs regularly. Restrict sudo to specific commands.",
                    evidence="\n".join(f"{u}: {c}" for u, c in root_sudo[:5]),
                    tags=["sudo", "privilege-escalation"],
                ))

            if failed_sudo:
                counts: dict[str, int] = {}
                for user in failed_sudo:
                    counts[user] = counts.get(user, 0) + 1
                for user, count in counts.items():
                    if count >= 3:
                        findings.append(Finding(
                            title=f"Multiple sudo auth failures for '{user}'",
                            description=f"User '{user}' failed sudo auth {count} times.",
                            severity=Severity.HIGH,
                            category=self.category,
                            remediation="Enable account lockout via PAM faillock.",
                            evidence=f"{log_path}: {count} sudo failures for {user}",
                            tags=["sudo", "brute-force", "authentication"],
                        ))
            break

        return findings

    def _check_credential_files(self) -> list[Finding]:
        findings: list[Finding] = []
        for user_home in self._list_user_homes():
            for rel_path, severity, description in CREDENTIAL_PATHS:
                full_path = rel_path.replace("~", user_home)
                if not self.executor.file_exists(full_path):
                    continue
                stat = self.executor.file_stat(full_path)
                finding_severity = severity
                if stat:
                    mode = stat["mode"]
                    if mode & 0o004:  # world-readable
                        finding_severity = Severity.CRITICAL
                        description = description + " — WORLD-READABLE!"
                findings.append(Finding(
                    title=f"Credential file found: {full_path}",
                    description=description,
                    severity=finding_severity,
                    category=self.category,
                    remediation=f"Restrict permissions: `chmod 600 {full_path}`",
                    evidence=f"{full_path} (mode: {oct(stat['mode']) if stat else 'unknown'})",
                    tags=["credentials", "sensitive-file"],
                ))
        return findings

    def _check_ssh_authorized_keys(self) -> list[Finding]:
        findings: list[Finding] = []
        for home in self._list_user_homes():
            ak_file = f"{home}/.ssh/authorized_keys"
            content = self.executor.read_file(ak_file)
            if not content:
                continue
            valid_keys = [l for l in content.strip().splitlines() if l and not l.startswith("#")]
            if not valid_keys:
                continue
            if home == "/root":
                findings.append(Finding(
                    title="SSH authorized_keys present for root account",
                    description=f"/root/.ssh/authorized_keys contains {len(valid_keys)} key(s).",
                    severity=Severity.HIGH,
                    category=self.category,
                    remediation="Set `PermitRootLogin no` in /etc/ssh/sshd_config.",
                    evidence=f"{ak_file}: {len(valid_keys)} keys",
                    tags=["ssh", "root-access"],
                ))
            elif len(valid_keys) > 5:
                user = home.split("/")[-1]
                findings.append(Finding(
                    title=f"Many SSH authorized_keys for {user} ({len(valid_keys)} keys)",
                    description=f"{ak_file} contains {len(valid_keys)} authorized keys.",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    remediation="Review all authorized_keys entries and remove stale ones.",
                    evidence=f"{ak_file}: {len(valid_keys)} keys",
                    tags=["ssh", "authorized-keys"],
                ))
        return findings

    def _check_failed_logins(self) -> list[Finding]:
        findings: list[Finding] = []
        result = self.executor.run_cmd("lastb -n 100", timeout=15)
        if not result.ok or not result.stdout.strip():
            return findings
        entries = [l for l in result.stdout.strip().splitlines() if l and "btmp begins" not in l]
        if len(entries) >= 10:
            findings.append(Finding(
                title=f"Multiple failed login attempts detected ({len(entries)} in lastb)",
                description=f"The system has {len(entries)} recent failed login attempts.",
                severity=Severity.HIGH if len(entries) >= 50 else Severity.MEDIUM,
                category=self.category,
                remediation="Enable fail2ban or firewalld rate-limiting.",
                evidence="\n".join(entries[:10]),
                tags=["authentication", "brute-force", "failed-login"],
            ))
        return findings

    def _list_user_homes(self) -> list[str]:
        """Return home directories to scan."""
        homes = ["/root"]
        home_dirs = self.executor.list_dir("/home")
        homes.extend(home_dirs)
        return homes
