import json
from pathlib import Path

from entropy_auditor.config import AuditConfig
from entropy_auditor.report import render_console, render_html, render_json, render_sarif
from entropy_auditor.scanner import scan_directory

FIXTURES = Path(__file__).parent / "fixtures"


def _findings():
    return scan_directory(FIXTURES, AuditConfig())


def test_render_json_is_valid_and_roundtrips():
    findings = _findings()
    payload = json.loads(render_json(findings, FIXTURES))
    assert payload["finding_count"] == len(findings)
    assert payload["tool"] == "entropy-auditor"
    assert len(payload["findings"]) == len(findings)


def test_render_sarif_has_required_top_level_keys():
    findings = _findings()
    sarif = json.loads(render_sarif(findings, FIXTURES))
    assert sarif["version"] == "2.1.0"
    assert "runs" in sarif
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "entropy-auditor"
    assert len(sarif["runs"][0]["results"]) == len(findings)


def test_render_console_no_crash_and_contains_summary():
    findings = _findings()
    text = render_console(findings, FIXTURES, use_color=False)
    assert "Summary" in text or "No findings" in text


def test_render_html_contains_findings():
    findings = _findings()
    html_out = render_html(findings, FIXTURES)
    assert "<html" in html_out
    for f in findings:
        assert f.rule_id in html_out


def test_render_console_empty_findings():
    text = render_console([], FIXTURES, use_color=False)
    assert "No findings" in text
