"""Report rendering for Markdown, JSON, and JUnit XML."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable, Optional

from .models import SEVERITY_ORDER, Finding, ScanResult


def render_report(result: ScanResult, fmt: str) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return json.dumps(result.as_dict(), indent=2, sort_keys=True)
    if fmt == "junit":
        return render_junit(result)
    if fmt == "markdown":
        return render_markdown(result)
    raise ValueError(f"Unsupported report format: {fmt}")


def write_report(path: Optional[str], content: str) -> None:
    if not path:
        print(content)
        return
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8")


def render_markdown(result: ScanResult) -> str:
    summary = result.summary()
    lines = [
        "# Compose Port Auditor Report",
        "",
        f"- Compose files: {', '.join(result.compose_files) or 'none'}",
        f"- Env files: {', '.join(result.env_files) or 'none'}",
        f"- README files: {', '.join(result.readme_files) or 'none'}",
        f"- Services: {result.service_count}",
        f"- Findings: {summary['total']} ({summary['error']} error, {summary['warning']} warning, {summary['info']} info)",
        "",
    ]
    if not result.findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    lines.extend(["| Severity | Rule | Service | Message |", "| --- | --- | --- | --- |"])
    for finding in result.findings:
        lines.append(
            f"| {finding.severity} | {finding.rule_id} | {finding.service or finding.location or '-'} | "
            f"{_escape_md(finding.message)} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_junit(result: ScanResult) -> str:
    suite = ET.Element(
        "testsuite",
        {
            "name": "compose-port-auditor",
            "tests": str(max(1, len(result.findings))),
            "failures": str(sum(1 for finding in result.findings if finding.severity == "error")),
            "errors": "0",
        },
    )
    if not result.findings:
        ET.SubElement(suite, "testcase", {"name": "no-findings", "classname": "compose-port-auditor"})
    for finding in result.findings:
        testcase = ET.SubElement(
            suite,
            "testcase",
            {"name": finding.rule_id, "classname": finding.service or "project"},
        )
        if finding.severity == "error":
            failure = ET.SubElement(testcase, "failure", {"message": finding.message, "type": finding.rule_id})
            failure.text = _finding_text(finding)
        elif finding.severity == "warning":
            skipped = ET.SubElement(testcase, "skipped", {"message": finding.message})
            skipped.text = _finding_text(finding)
    return ET.tostring(suite, encoding="unicode")


def should_fail(findings: Iterable[Finding], threshold: str) -> bool:
    threshold = threshold.lower()
    if threshold not in SEVERITY_ORDER:
        raise ValueError("--check must be one of info, warning, error")
    return any(SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[threshold] for finding in findings)


def _finding_text(finding: Finding) -> str:
    return f"{finding.title}: {finding.message}"


def _escape_md(value: str) -> str:
    return value.replace("|", "\\|")
