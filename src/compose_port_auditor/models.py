"""Shared data structures for scans and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}


@dataclass
class PortBinding:
    service: str
    container_port: int
    host_port: Optional[int] = None
    host_ip: Optional[str] = None
    protocol: str = "tcp"
    raw: Any = None


@dataclass
class Service:
    name: str
    definition: Dict[str, Any]
    ports: List[PortBinding] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    message: str
    service: Optional[str] = None
    location: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "message": self.message,
            "service": self.service,
            "location": self.location,
            "evidence": self.evidence,
        }


@dataclass
class ScanResult:
    compose_files: List[str]
    env_files: List[str]
    readme_files: List[str]
    findings: List[Finding]
    service_count: int
    metadata: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "compose_files": self.compose_files,
            "env_files": self.env_files,
            "readme_files": self.readme_files,
            "service_count": self.service_count,
            "summary": self.summary(),
            "findings": [finding.as_dict() for finding in self.findings],
            "metadata": self.metadata,
        }

    def summary(self) -> Dict[str, int]:
        counts = {"info": 0, "warning": 0, "error": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        counts["total"] = len(self.findings)
        return counts
