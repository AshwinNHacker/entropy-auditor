from pathlib import Path

import pytest

from entropy_auditor.baseline import apply_baseline, load_baseline, write_baseline
from entropy_auditor.config import AuditConfig
from entropy_auditor.scanner import filter_by_min_severity, scan_directory, scan_file

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def config() -> AuditConfig:
    return AuditConfig()


def test_vulnerable_python_file_flags_secrets_and_weak_rng(config):
    findings = scan_file(FIXTURES / "sample_vulnerable.py", FIXTURES, config)
    rule_ids = {f.rule_id for f in findings}

    assert "aws-access-key-id" in rule_ids
    assert "stripe-live-key" in rule_ids
    assert "generic-connection-string" in rule_ids
    assert "py-random-module-call" in rule_ids
    assert "py-random-seed-predictable" in rule_ids
    assert "py-weak-hash-for-token" in rule_ids


def test_weak_rng_severity_escalated_near_security_context(config):
    findings = scan_file(FIXTURES / "sample_vulnerable.py", FIXTURES, config)
    reset_token_findings = [
        f for f in findings
        if f.rule_id == "py-random-module-call" and f.line <= 23
    ]
    assert reset_token_findings
    assert all(f.severity in ("HIGH", "CRITICAL") for f in reset_token_findings)


def test_js_weak_rng_detected(config):
    findings = scan_file(FIXTURES / "sample_weak_rng.js", FIXTURES, config)
    rule_ids = {f.rule_id for f in findings}
    assert "js-math-random" in rule_ids
    # crypto.getRandomValues should not trigger a weak-rng finding
    safe_lines = [f for f in findings if f.line >= 13]
    assert not any(f.category == "weak-rng" for f in safe_lines)


def test_clean_file_has_no_findings(config):
    findings = scan_file(FIXTURES / "sample_clean.py", FIXTURES, config)
    assert findings == []


def test_scan_directory_aggregates_all_files(config):
    findings = scan_directory(FIXTURES, config)
    files_with_findings = {f.file for f in findings}
    assert "sample_vulnerable.py" in files_with_findings
    assert "sample_weak_rng.js" in files_with_findings
    assert "sample_clean.py" not in files_with_findings


def test_inline_ignore_comment_suppresses_finding(tmp_path, config):
    f = tmp_path / "ignored.py"
    f.write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # entropy-auditor: ignore\n'
    )
    findings = scan_file(f, tmp_path, config)
    assert findings == []


def test_filter_by_min_severity(config):
    findings = scan_directory(FIXTURES, config)
    high_only = filter_by_min_severity(findings, "HIGH")
    assert all(f.severity in ("HIGH", "CRITICAL") for f in high_only)
    assert len(high_only) <= len(findings)


def test_disabled_rule_is_not_reported():
    config = AuditConfig(disabled_rules=["aws-access-key-id"])
    findings = scan_file(FIXTURES / "sample_vulnerable.py", FIXTURES, config)
    assert not any(f.rule_id == "aws-access-key-id" for f in findings)


def test_baseline_roundtrip(tmp_path, config):
    findings = scan_directory(FIXTURES, config)
    baseline_path = tmp_path / "baseline.json"
    write_baseline(findings, baseline_path)

    fingerprints = load_baseline(baseline_path)
    assert fingerprints == {f.fingerprint for f in findings}

    suppressed = apply_baseline(findings, fingerprints)
    assert suppressed == []


def test_exclude_dirs_respected(tmp_path):
    vendor_dir = tmp_path / "vendor"
    vendor_dir.mkdir()
    (vendor_dir / "leaky.py").write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n')
    config = AuditConfig()
    findings = scan_directory(tmp_path, config)
    assert findings == []


def test_fingerprint_is_stable_across_unrelated_line_shifts(tmp_path, config):
    content_v1 = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
    content_v2 = '\n\n' + content_v1  # same secret line, shifted down by 2 lines

    f1 = tmp_path / "a.py"
    f1.write_text(content_v1)
    findings_v1 = scan_file(f1, tmp_path, config)

    f2 = tmp_path / "a.py"
    f2.write_text(content_v2)
    findings_v2 = scan_file(f2, tmp_path, config)

    assert findings_v1[0].fingerprint == findings_v2[0].fingerprint
