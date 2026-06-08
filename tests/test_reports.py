import json
import xml.etree.ElementTree as ET

from compose_port_auditor.models import Finding, ScanResult
from compose_port_auditor.reports import render_junit, render_markdown, render_report, should_fail, write_report


def result_with_findings():
    return ScanResult(
        compose_files=["compose.yml"],
        env_files=[],
        readme_files=["README.md"],
        service_count=1,
        findings=[
            Finding("CPA001", "Duplicate", "error", "port reused", service="api"),
            Finding("CPA004", "Health", "warning", "missing healthcheck", service="api"),
        ],
    )


def test_render_json_contains_summary():
    data = json.loads(render_report(result_with_findings(), "json"))
    assert data["summary"]["error"] == 1
    assert data["findings"][0]["rule_id"] == "CPA001"


def test_render_markdown_contains_table():
    markdown = render_markdown(result_with_findings())
    assert "| Severity | Rule | Service | Message |" in markdown
    assert "CPA004" in markdown


def test_render_junit_marks_errors_as_failures():
    root = ET.fromstring(render_junit(result_with_findings()))
    assert root.attrib["failures"] == "1"
    assert root.find(".//failure") is not None
    assert root.find(".//skipped") is not None


def test_should_fail_respects_thresholds():
    result = result_with_findings()
    assert should_fail(result.findings, "warning") is True
    assert should_fail([Finding("CPA009", "Network", "info", "implicit")], "warning") is False


def test_write_report_creates_parent_directory(tmp_path):
    output = tmp_path / "nested" / "report.md"
    write_report(str(output), "hello")
    assert output.read_text(encoding="utf-8") == "hello"
