from pathlib import Path

from compose_port_auditor.config import DEFAULT_CONFIG
from compose_port_auditor.models import Service
from compose_port_auditor.parser import parse_ports
from compose_port_auditor.rules import run_rules


def service(name, definition):
    item = Service(name=name, definition=definition)
    item.ports = parse_ports(name, definition.get("ports", []))
    return item


def rule_ids(findings):
    return [finding.rule_id for finding in findings]


def test_duplicate_host_port_is_error():
    findings = run_rules(
        [service("api", {"ports": ["8080:80"], "healthcheck": {}}), service("web", {"ports": ["8080:8080"], "healthcheck": {}})],
        [],
        set(),
        DEFAULT_CONFIG,
    )
    duplicate = next(f for f in findings if f.rule_id == "CPA001")
    assert duplicate.severity == "error"
    assert duplicate.evidence["host_port"] == 8080


def test_wildcard_and_loopback_same_port_conflict():
    findings = run_rules(
        [service("api", {"ports": ["0.0.0.0:8080:80"], "healthcheck": {}}), service("web", {"ports": ["127.0.0.1:8080:80"], "healthcheck": {}})],
        [],
        set(),
        DEFAULT_CONFIG,
    )
    assert "CPA001" in rule_ids(findings)


def test_different_specific_host_ips_do_not_conflict():
    findings = run_rules(
        [service("api", {"ports": ["127.0.0.1:8080:80"], "healthcheck": {}}), service("web", {"ports": ["127.0.0.2:8080:80"], "healthcheck": {}})],
        [],
        set(),
        DEFAULT_CONFIG,
    )
    assert "CPA001" not in rule_ids(findings)


def test_public_exposure_warns_for_all_interfaces():
    findings = run_rules([service("api", {"ports": ["0.0.0.0:8080:80"], "healthcheck": {}})], [], set(), DEFAULT_CONFIG)
    assert "CPA002" in rule_ids(findings)


def test_public_exposure_allowlist_suppresses_warning():
    config = dict(DEFAULT_CONFIG, allowed_public_ports=[8080])
    findings = run_rules([service("api", {"ports": ["0.0.0.0:8080:80"], "healthcheck": {}})], [], set(), config)
    assert "CPA002" not in rule_ids(findings)


def test_privileged_container_is_error():
    findings = run_rules([service("worker", {"privileged": True, "healthcheck": {}})], [], set(), DEFAULT_CONFIG)
    assert next(f for f in findings if f.rule_id == "CPA003").severity == "error"


def test_missing_healthcheck_warns():
    findings = run_rules([service("api", {"image": "nginx:1.27"})], [], set(), DEFAULT_CONFIG)
    assert "CPA004" in rule_ids(findings)


def test_sensitive_environment_default_value_is_error():
    findings = run_rules([service("api", {"healthcheck": {}, "environment": {"ADMIN_PASSWORD": "password"}})], [], set(), DEFAULT_CONFIG)
    finding = next(f for f in findings if f.rule_id == "CPA005")
    assert finding.severity == "error"
    assert finding.evidence["default_like_value"] is True


def test_sensitive_env_file_is_detected(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("PRIVATE_KEY_PLACEHOLDER=placeholder-key\n", encoding="utf-8")
    findings = run_rules([], [env_file], set(), DEFAULT_CONFIG)
    assert next(f for f in findings if f.rule_id == "CPA005").location == str(env_file)


def test_dangerous_volume_mount_is_error():
    findings = run_rules([service("api", {"healthcheck": {}, "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]})], [], set(), DEFAULT_CONFIG)
    assert next(f for f in findings if f.rule_id == "CPA006").severity == "error"


def test_unpinned_image_latest_warns():
    findings = run_rules([service("api", {"healthcheck": {}, "image": "nginx:latest"})], [], set(), DEFAULT_CONFIG)
    assert "CPA007" in rule_ids(findings)


def test_unpinned_image_missing_tag_warns():
    findings = run_rules([service("api", {"healthcheck": {}, "image": "redis"})], [], set(), DEFAULT_CONFIG)
    assert "CPA007" in rule_ids(findings)


def test_pinned_image_tag_is_not_reported():
    findings = run_rules([service("api", {"healthcheck": {}, "image": "redis:7.2.5"})], [], set(), DEFAULT_CONFIG)
    assert "CPA007" not in rule_ids(findings)


def test_readme_missing_and_extra_ports_reported():
    findings = run_rules([service("api", {"ports": ["8080:80"], "healthcheck": {}})], [], {9090}, DEFAULT_CONFIG)
    cpa008 = [f for f in findings if f.rule_id == "CPA008"]
    assert len(cpa008) == 2


def test_implicit_network_is_info():
    findings = run_rules([service("api", {"healthcheck": {}})], [], set(), DEFAULT_CONFIG)
    finding = next(f for f in findings if f.rule_id == "CPA009")
    assert finding.severity == "info"


def test_config_ignore_rule_and_override():
    config = dict(DEFAULT_CONFIG, ignore_rules=["CPA004"], severity_overrides={"CPA009": "warning"})
    findings = run_rules([service("api", {})], [], set(), config)
    assert "CPA004" not in rule_ids(findings)
    assert next(f for f in findings if f.rule_id == "CPA009").severity == "warning"
