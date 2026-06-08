import json
from pathlib import Path

from compose_port_auditor.cli import main


def write_stack(root: Path, compose: str, readme: str = "API http://127.0.0.1:8080") -> None:
    (root / "compose.yml").write_text(compose, encoding="utf-8")
    (root / "README.md").write_text(readme, encoding="utf-8")


def test_cli_scan_json_output_creates_parent(tmp_path: Path):
    write_stack(
        tmp_path,
        """
services:
  api:
    image: nginx:1.27
    ports:
      - "127.0.0.1:8080:80"
    healthcheck: {}
    networks:
      - app
""",
    )
    output = tmp_path / "reports" / "audit.json"
    code = main(["scan", str(tmp_path), "--format", "json", "--output", str(output)])
    assert code == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["service_count"] == 1


def test_cli_check_warning_returns_two(tmp_path: Path):
    write_stack(tmp_path, "services:\n  api:\n    image: nginx:latest\n")
    assert main(["scan", str(tmp_path), "--check", "warning"]) == 2


def test_cli_check_error_allows_warning(tmp_path: Path):
    write_stack(tmp_path, "services:\n  api:\n    image: nginx:latest\n")
    assert main(["scan", str(tmp_path), "--check", "error"]) == 0


def test_cli_init_config(tmp_path: Path):
    output = tmp_path / "config" / "audit.yml"
    assert main(["init-config", "--output", str(output)]) == 0
    assert "require_healthcheck" in output.read_text(encoding="utf-8")


def test_cli_explain_known_rule(capsys):
    assert main(["explain", "CPA001"]) == 0
    assert "CPA001" in capsys.readouterr().out


def test_cli_explain_unknown_rule(capsys):
    assert main(["explain", "CPA999"]) == 1
    assert "Unknown rule" in capsys.readouterr().err
