"""Configuration loading and defaults."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from .yaml_loader import load_yaml


DEFAULT_CONFIG: Dict[str, Any] = {
    "severity_overrides": {},
    "allowed_public_ports": [],
    "allowed_sensitive_env": [],
    "allowed_dangerous_volumes": [],
    "require_healthcheck": True,
    "ignore_rules": [],
}


def default_config_text() -> str:
    return (
        "# compose-port-auditor configuration\n"
        "severity_overrides: {}\n"
        "allowed_public_ports: []\n"
        "allowed_sensitive_env: []\n"
        "allowed_dangerous_volumes: []\n"
        "require_healthcheck: true\n"
        "ignore_rules: []\n"
    )


def load_config(path: Optional[str]) -> Dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    if not path:
        return config

    config_path = Path(path)
    raw = config_path.read_text(encoding="utf-8")
    if config_path.suffix.lower() == ".json":
        loaded = json.loads(raw)
    else:
        loaded = load_yaml(raw)

    if loaded is None:
        return config
    if not isinstance(loaded, dict):
        raise ValueError(f"Config must be a mapping: {config_path}")
    config.update(loaded)
    return config
