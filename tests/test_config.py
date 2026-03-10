"""Tests for configuration loading."""
import textwrap
from pathlib import Path

import pytest
import yaml

from linvapt.config import ScanConfig, load_config


class TestLoadConfig:
    def test_load_defaults_when_no_file(self, tmp_path):
        cfg = load_config(tmp_path / "nonexistent.yaml")
        assert isinstance(cfg, ScanConfig)
        assert cfg.target == "127.0.0.1"
        assert cfg.nmap_intensity == 3
        assert cfg.modules.port_scan is True
        assert cfg.modules.openscap is False

    def test_load_from_yaml(self, tmp_path):
        config_file = tmp_path / "test_config.yaml"
        config_file.write_text(textwrap.dedent("""
            scan:
              target: "10.0.0.1"
              nmap_intensity: 5
              modules:
                port_scan: false
                lynis: true
            report:
              formats:
                - json
        """))
        cfg = load_config(config_file)
        assert cfg.target == "10.0.0.1"
        assert cfg.nmap_intensity == 5
        assert cfg.modules.port_scan is False
        assert cfg.modules.lynis is True
        assert cfg.report.formats == ["json"]

    def test_enabled_modules(self, tmp_path):
        config_file = tmp_path / "cfg.yaml"
        config_file.write_text(textwrap.dedent("""
            scan:
              modules:
                port_scan: true
                firewall: true
                lynis: false
                openscap: false
                user_activity: true
                web_scan: false
                ssl_scan: false
                privesc: false
                file_exposure: false
                anomaly: false
        """))
        cfg = load_config(config_file)
        enabled = cfg.enabled_modules()
        assert "port_scan" in enabled
        assert "firewall" in enabled
        assert "lynis" not in enabled
        assert "openscap" not in enabled
