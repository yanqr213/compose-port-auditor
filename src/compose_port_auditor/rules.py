"""Audit rules for Compose projects."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from .models import Finding, PortBinding, Service
from .parser import collect_service_environment, parse_env_file


SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|apikey|api_key|access_key|private_key|credential)",
    re.IGNORECASE,
)
DEFAULT_VALUE_RE = re.compile(r"^(admin|password|changeme|change_me|secret|token|root|test|demo|123456)$", re.IGNORECASE)
DANGEROUS_VOLUME_TARGETS = {"/var/run/docker.sock", "/", "/root", "/etc", "/var/lib/docker"}
UNPINNED_TAGS = {"", "latest", "stable", "main", "master", "dev"}


def run_rules(
    services: List[Service],
    env_files: Iterable[Path],
    readme_ports: Set[int],
    config: Dict[str, Any],
) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(_host_port_duplicates(services))
    findings.extend(_public_exposure(services, config))
    findings.extend(_service_rules(services, config))
    findings.extend(_env_file_rules(env_files, config))
    findings.extend(_readme_mismatch(services, readme_ports))
    return _apply_config(findings, config)


def _host_port_duplicates(services: List[Service]) -> List[Finding]:
    by_port: Dict[tuple, List[PortBinding]] = defaultdict(list)
    for service in services:
        for port in service.ports:
            if port.host_port is None:
                continue
            key = (port.host_port, port.protocol)
            by_port[key].append(port)

    findings: List[Finding] = []
    for (host_port, protocol), bindings in by_port.items():
        conflicting = _conflicting_bindings(bindings)
        if len(conflicting) < 2:
            continue
        host_ips = sorted({_display_host_ip(binding.host_ip) for binding in conflicting})
        services_text = ", ".join(sorted({binding.service for binding in conflicting}))
        findings.append(
            Finding(
                rule_id="CPA001",
                title="Host port is reused",
                severity="error",
                message=f"{'/'.join(host_ips)}:{host_port}/{protocol} is published by multiple services: {services_text}.",
                evidence={
                    "host_ips": host_ips,
                    "host_port": host_port,
                    "protocol": protocol,
                    "services": sorted({binding.service for binding in conflicting}),
                },
            )
        )
    return findings


def _display_host_ip(host_ip: Optional[str]) -> str:
    if host_ip in {None, "", "0.0.0.0", "::", "[::]"}:
        return "*"
    return str(host_ip)


def _conflicting_bindings(bindings: List[PortBinding]) -> List[PortBinding]:
    wildcard = [binding for binding in bindings if _display_host_ip(binding.host_ip) == "*"]
    if wildcard and len(bindings) > 1:
        return bindings

    by_host: Dict[str, List[PortBinding]] = defaultdict(list)
    for binding in bindings:
        by_host[_display_host_ip(binding.host_ip)].append(binding)
    conflicts: List[PortBinding] = []
    for host_bindings in by_host.values():
        if len(host_bindings) > 1:
            conflicts.extend(host_bindings)
    return conflicts


def _public_exposure(services: List[Service], config: Dict[str, Any]) -> List[Finding]:
    allowed = {int(port) for port in config.get("allowed_public_ports", [])}
    findings: List[Finding] = []
    for service in services:
        for port in service.ports:
            if port.host_port is None:
                continue
            host_ip = port.host_ip or "0.0.0.0"
            if host_ip in {"0.0.0.0", "::", "[::]"} and port.host_port not in allowed:
                findings.append(
                    Finding(
                        rule_id="CPA002",
                        title="Port is exposed on all interfaces",
                        severity="warning",
                        service=service.name,
                        message=f"{service.name} publishes {port.host_port}:{port.container_port}/{port.protocol} on {host_ip}.",
                        evidence={"host_ip": host_ip, "host_port": port.host_port, "container_port": port.container_port},
                    )
                )
    return findings


def _service_rules(services: List[Service], config: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    for service in services:
        definition = service.definition
        if definition.get("privileged") is True:
            findings.append(
                Finding(
                    rule_id="CPA003",
                    title="Privileged container",
                    severity="error",
                    service=service.name,
                    message=f"{service.name} runs with privileged: true.",
                )
            )

        if config.get("require_healthcheck", True) and "healthcheck" not in definition:
            findings.append(
                Finding(
                    rule_id="CPA004",
                    title="Missing healthcheck",
                    severity="warning",
                    service=service.name,
                    message=f"{service.name} does not define a healthcheck.",
                )
            )

        findings.extend(_service_env_rules(service, config))
        findings.extend(_volume_rules(service, config))
        findings.extend(_image_rules(service))
        findings.extend(_network_rules(service))
    return findings


def _service_env_rules(service: Service, config: Dict[str, Any]) -> List[Finding]:
    allowed = set(config.get("allowed_sensitive_env", []))
    findings: List[Finding] = []
    for key, value in collect_service_environment(service).items():
        if key in allowed:
            continue
        if SENSITIVE_KEY_RE.search(key):
            severity = "error" if value and DEFAULT_VALUE_RE.match(value) else "warning"
            findings.append(
                Finding(
                    rule_id="CPA005",
                    title="Sensitive environment key",
                    severity=severity,
                    service=service.name,
                    message=f"{service.name} defines sensitive environment key {key}.",
                    evidence={"key": key, "default_like_value": bool(value and DEFAULT_VALUE_RE.match(value))},
                )
            )
    return findings


def _env_file_rules(env_files: Iterable[Path], config: Dict[str, Any]) -> List[Finding]:
    allowed = set(config.get("allowed_sensitive_env", []))
    findings: List[Finding] = []
    for path in env_files:
        for key, value in parse_env_file(path).items():
            if key in allowed or not SENSITIVE_KEY_RE.search(key):
                continue
            severity = "error" if value and DEFAULT_VALUE_RE.match(value) else "warning"
            findings.append(
                Finding(
                    rule_id="CPA005",
                    title="Sensitive environment key",
                    severity=severity,
                    location=str(path),
                    message=f"{path.name} defines sensitive environment key {key}.",
                    evidence={"key": key, "default_like_value": bool(value and DEFAULT_VALUE_RE.match(value))},
                )
            )
    return findings


def _volume_rules(service: Service, config: Dict[str, Any]) -> List[Finding]:
    allowed = set(config.get("allowed_dangerous_volumes", []))
    findings: List[Finding] = []
    volumes = service.definition.get("volumes", []) or []
    for volume in volumes:
        source = ""
        target = ""
        read_only = False
        if isinstance(volume, str):
            parts = volume.split(":")
            source = parts[0] if parts else ""
            target = parts[1] if len(parts) > 1 else parts[0]
            read_only = len(parts) > 2 and parts[2].lower() in {"ro", "readonly"}
        elif isinstance(volume, dict):
            source = str(volume.get("source", ""))
            target = str(volume.get("target", ""))
            read_only = bool(volume.get("read_only") or volume.get("readonly"))
        marker = f"{source}:{target}"
        if marker in allowed or source in allowed or target in allowed:
            continue
        dangerous = target in DANGEROUS_VOLUME_TARGETS or source in DANGEROUS_VOLUME_TARGETS
        host_writable = source.startswith("/") and not read_only
        if dangerous or host_writable:
            findings.append(
                Finding(
                    rule_id="CPA006",
                    title="Risky volume mount",
                    severity="warning" if read_only else "error",
                    service=service.name,
                    message=f"{service.name} mounts {source or '<anonymous>'} to {target or '<unknown>'}.",
                    evidence={"source": source, "target": target, "read_only": read_only},
                )
            )
    return findings


def _image_rules(service: Service) -> List[Finding]:
    image = service.definition.get("image")
    if not image or not isinstance(image, str):
        return []
    tag = _image_tag(image)
    if tag in UNPINNED_TAGS:
        return [
            Finding(
                rule_id="CPA007",
                title="Image tag is not pinned",
                severity="warning",
                service=service.name,
                message=f"{service.name} uses unpinned image tag {image}.",
                evidence={"image": image, "tag": tag or None},
            )
        ]
    return []


def _image_tag(image: str) -> str:
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return ""
    return last_segment.rsplit(":", 1)[-1]


def _network_rules(service: Service) -> List[Finding]:
    networks = service.definition.get("networks")
    if networks is None:
        return [
            Finding(
                rule_id="CPA009",
                title="Network configuration is implicit",
                severity="info",
                service=service.name,
                message=f"{service.name} uses the implicit default network.",
            )
        ]
    if isinstance(networks, list) and "host" in networks:
        return [
            Finding(
                rule_id="CPA009",
                title="Network configuration is broad",
                severity="warning",
                service=service.name,
                message=f"{service.name} uses host networking.",
            )
        ]
    if isinstance(networks, str) and networks == "host":
        return [
            Finding(
                rule_id="CPA009",
                title="Network configuration is broad",
                severity="warning",
                service=service.name,
                message=f"{service.name} uses host networking.",
            )
        ]
    return []


def _readme_mismatch(services: List[Service], readme_ports: Set[int]) -> List[Finding]:
    compose_ports = {port.host_port for service in services for port in service.ports if port.host_port}
    if not readme_ports:
        return []
    missing_in_readme = sorted(compose_ports - readme_ports)
    extra_in_readme = sorted(readme_ports - compose_ports)
    findings: List[Finding] = []
    if missing_in_readme:
        findings.append(
            Finding(
                rule_id="CPA008",
                title="README misses published ports",
                severity="warning",
                message="README does not mention every published host port.",
                evidence={"missing_in_readme": missing_in_readme},
            )
        )
    if extra_in_readme:
        findings.append(
            Finding(
                rule_id="CPA008",
                title="README mentions ports not in Compose",
                severity="warning",
                message="README mentions ports that are not published by Compose.",
                evidence={"extra_in_readme": extra_in_readme},
            )
        )
    return findings


def _apply_config(findings: List[Finding], config: Dict[str, Any]) -> List[Finding]:
    ignored = set(config.get("ignore_rules", []))
    overrides = dict(config.get("severity_overrides", {}))
    filtered: List[Finding] = []
    for finding in findings:
        if finding.rule_id in ignored:
            continue
        if finding.rule_id in overrides:
            finding.severity = str(overrides[finding.rule_id])
        filtered.append(finding)
    return filtered
