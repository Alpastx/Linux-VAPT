from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from linvapt.utils.logger import get_logger

log = get_logger(__name__)

DEFAULT_CONFIG_PATH = Path(__file__).parent.parent / "config.yaml"


@dataclass
class ModulesConfig:
    port_scan: bool = True
    firewall: bool = True
    lynis: bool = True
    openscap: bool = False
    user_activity: bool = True
    web_scan: bool = False
    ssl_scan: bool = False
    privesc: bool = True
    file_exposure: bool = True
    anomaly: bool = True


@dataclass
class WebConfig:
    target_url: str = "http://localhost:80"
    zap_api_key: str = "linvapt-zap-key"
    zap_address: str = "http://localhost:8080"


@dataclass
class SSLConfig:
    target: str = "localhost:443"


@dataclass
class AnomalyConfig:
    process_whitelist: list[str] = field(default_factory=lambda: [
        "systemd", "sshd", "crond", "python3", "bash", "sh",
    ])
    cpu_threshold: float = 80.0
    mem_threshold: float = 50.0
    allowed_outbound_ports: list[int] = field(default_factory=lambda: [22, 53, 80, 443, 123])


@dataclass
class ReportConfig:
    output_dir: str = "reports"
    formats: list[str] = field(default_factory=lambda: ["json", "txt", "csv"])
    min_severity: str = "LOW"
    keep_last: int = 0


@dataclass
class SchedulerConfig:
    command: str = "linvapt scan --all"
    log_file: str = "/var/log/linvapt/scheduled.log"


@dataclass
class ScanConfig:
    target: str = "127.0.0.1"
    nmap_intensity: int = 3
    scanner_timeout: int = 300
    modules: ModulesConfig = field(default_factory=ModulesConfig)
    web: WebConfig = field(default_factory=WebConfig)
    ssl: SSLConfig = field(default_factory=SSLConfig)
    anomaly: AnomalyConfig = field(default_factory=AnomalyConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    scheduler: SchedulerConfig = field(default_factory=SchedulerConfig)

    def enabled_modules(self) -> list[str]:
        return [
            name for name, enabled in vars(self.modules).items() if enabled
        ]


def _merge(base: dict, override: dict) -> dict:
    """Deep-merge override into base."""
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path: str | Path | None = None) -> ScanConfig:
    """Load and validate configuration from a YAML file."""
    config_path = Path(path) if path else DEFAULT_CONFIG_PATH

    raw: dict[str, Any] = {}
    if config_path.exists():
        with open(config_path) as f:
            raw = yaml.safe_load(f) or {}
        log.debug(f"Loaded config from {config_path}")
    else:
        log.warning(f"Config file not found at {config_path}, using defaults.")

    scan_raw = raw.get("scan", {})
    cfg = ScanConfig(
        target=scan_raw.get("target", "127.0.0.1"),
        nmap_intensity=scan_raw.get("nmap_intensity", 3),
        scanner_timeout=scan_raw.get("scanner_timeout", 300),
        modules=ModulesConfig(**scan_raw.get("modules", {})),
        web=WebConfig(**raw.get("web", {})),
        ssl=SSLConfig(**raw.get("ssl", {})),
        anomaly=AnomalyConfig(**raw.get("anomaly", {})),
        report=ReportConfig(**raw.get("report", {})),
        scheduler=SchedulerConfig(**raw.get("scheduler", {})),
    )
    return cfg
