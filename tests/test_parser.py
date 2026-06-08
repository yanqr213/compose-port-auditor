from pathlib import Path

from compose_port_auditor.parser import (
    collect_services,
    extract_readme_ports,
    parse_env_file,
    parse_ports,
    read_compose,
)
from compose_port_auditor.yaml_loader import _fallback_load


def test_parse_short_port_with_host_ip():
    ports = parse_ports("web", ["127.0.0.1:8080:80/tcp"])
    assert ports[0].host_ip == "127.0.0.1"
    assert ports[0].host_port == 8080
    assert ports[0].container_port == 80
    assert ports[0].protocol == "tcp"


def test_parse_short_port_without_host_ip_defaults_container():
    ports = parse_ports("web", ["8080:80"])
    assert ports[0].host_ip is None
    assert ports[0].host_port == 8080
    assert ports[0].container_port == 80


def test_parse_long_port_syntax():
    ports = parse_ports("web", [{"target": 443, "published": "8443", "host_ip": "0.0.0.0", "protocol": "tcp"}])
    assert ports[0].host_port == 8443
    assert ports[0].container_port == 443
    assert ports[0].host_ip == "0.0.0.0"


def test_parse_env_file_supports_export_and_quotes(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("export APP_MODE='demo'\nLOG_LEVEL=info\n# comment\n", encoding="utf-8")
    assert parse_env_file(env_file) == {"APP_MODE": "demo", "LOG_LEVEL": "info"}


def test_extract_readme_ports_ignores_years(tmp_path: Path):
    readme = tmp_path / "README.md"
    readme.write_text("Released in 2026. API: http://127.0.0.1:8080. DB port 5432.", encoding="utf-8")
    assert extract_readme_ports([readme]) == {8080, 5432}


def test_extract_readme_ports_does_not_capture_ip_octets(tmp_path: Path):
    readme = tmp_path / "README.md"
    readme.write_text("Services:\n- API: http://127.0.0.1:8080\n- DB: 127.0.0.1:5432\n", encoding="utf-8")
    assert extract_readme_ports([readme]) == {8080, 5432}


def test_fallback_yaml_loads_simple_compose():
    data = _fallback_load(
        """
services:
  web:
    image: nginx:1.27
    ports:
      - "8080:80"
    environment:
      LOG_LEVEL: info
"""
    )
    assert data["services"]["web"]["ports"] == ["8080:80"]
    assert data["services"]["web"]["environment"]["LOG_LEVEL"] == "info"


def test_collect_services_adds_ports_and_path(tmp_path: Path):
    compose = tmp_path / "compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx:1.27\n    ports:\n      - '8080:80'\n", encoding="utf-8")
    services = collect_services({compose: read_compose(compose)})
    assert services[0].name == "web"
    assert services[0].ports[0].host_port == 8080
    assert services[0].definition["_compose_path"] == str(compose)
