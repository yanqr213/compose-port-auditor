"""Compose, env, and README parsing utilities."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from .models import PortBinding, Service
from .yaml_loader import load_yaml


COMPOSE_NAMES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
)

PORT_RE = re.compile(
    r"^(?:(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|\[[^\]]+\]):)?"
    r"(?:(?P<host>\d+):)?(?P<container>\d+)(?:/(?P<protocol>[a-zA-Z0-9]+))?$"
)
README_PORT_RE = re.compile(
    r"(?:(?:https?://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[[^\]]+\])[:/](?P<hosted>\d{2,5}))"
    r"|(?:port|ports|端口|服务|service|listen|listens|listening)\D{0,24}(?P<labelled>(?<![\d.])[1-9]\d{2,4}(?!\d)(?!\.\d))"
    r"|(?P<mapping>\b[1-9]\d{2,4}:\d{1,5}\b)",
    re.IGNORECASE,
)


def discover_files(root: Path, names: Iterable[str]) -> List[Path]:
    found: List[Path] = []
    wanted = set(names)
    for current_root, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", "venv", "__pycache__"}]
        for file_name in files:
            if file_name in wanted:
                found.append(Path(current_root) / file_name)
    return sorted(found)


def read_compose(path: Path) -> Dict[str, Any]:
    data = load_yaml(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Compose file must be a mapping: {path}")
    return data


def collect_services(compose_docs: Dict[Path, Dict[str, Any]]) -> List[Service]:
    services: List[Service] = []
    for path, doc in compose_docs.items():
        raw_services = doc.get("services", {})
        if not isinstance(raw_services, dict):
            continue
        for name, definition in raw_services.items():
            if not isinstance(definition, dict):
                continue
            service = Service(name=str(name), definition=dict(definition))
            service.ports = parse_ports(str(name), definition.get("ports", []))
            service.definition["_compose_path"] = str(path)
            services.append(service)
    return services


def parse_ports(service_name: str, ports_value: Any) -> List[PortBinding]:
    ports: List[PortBinding] = []
    if ports_value is None:
        return ports
    values = ports_value if isinstance(ports_value, list) else [ports_value]
    for raw in values:
        binding = _parse_port(service_name, raw)
        if binding:
            ports.append(binding)
    return ports


def _parse_port(service_name: str, raw: Any) -> Optional[PortBinding]:
    if isinstance(raw, int):
        return PortBinding(service=service_name, container_port=raw, raw=raw)
    if isinstance(raw, str):
        text = raw.strip().strip('"').strip("'")
        match = PORT_RE.match(text)
        if not match:
            return None
        return PortBinding(
            service=service_name,
            host_ip=match.group("ip"),
            host_port=_int_or_none(match.group("host")),
            container_port=int(match.group("container")),
            protocol=(match.group("protocol") or "tcp").lower(),
            raw=raw,
        )
    if isinstance(raw, dict):
        target = raw.get("target")
        published = raw.get("published")
        if target is None:
            return None
        return PortBinding(
            service=service_name,
            host_ip=str(raw.get("host_ip")) if raw.get("host_ip") is not None else None,
            host_port=_int_or_none(published),
            container_port=int(target),
            protocol=str(raw.get("protocol", "tcp")).lower(),
            raw=raw,
        )
    return None


def _int_or_none(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_env_file(path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def collect_service_environment(service: Service) -> Dict[str, str]:
    env: Dict[str, str] = {}
    raw_env = service.definition.get("environment", {})
    if isinstance(raw_env, dict):
        for key, value in raw_env.items():
            env[str(key)] = "" if value is None else str(value)
    elif isinstance(raw_env, list):
        for item in raw_env:
            if not isinstance(item, str):
                continue
            if "=" in item:
                key, value = item.split("=", 1)
                env[key] = value
            else:
                env[item] = ""
    return env


def extract_readme_ports(paths: Iterable[Path]) -> Set[int]:
    ports: Set[int] = set()
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in README_PORT_RE.finditer(text):
            raw = match.group("hosted") or match.group("labelled")
            if not raw and match.group("mapping"):
                raw = match.group("mapping").split(":", 1)[0]
            if not raw:
                continue
            port = int(raw)
            if 1 <= port <= 65535:
                ports.add(port)
    return ports
