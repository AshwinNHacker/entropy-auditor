import json
import shutil
from pathlib import Path

import pytest

from entropy_auditor.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def scan_root(tmp_path):
    """Copy fixtures into an isolated tmp dir so baseline files written
    during tests don't pollute the real fixtures directory."""
    dest = tmp_path / "root"
    shutil.copytree(FIXTURES, dest)
    return dest


def test_cli_scan_exits_nonzero_on_findings(scan_root, capsys):
    code = main(["scan", str(scan_root), "--format", "json", "--no-color"])
    assert code == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["finding_count"] > 0


def test_cli_scan_json_output_to_file(scan_root, tmp_path):
    out_file = tmp_path / "report.json"
    code = main(["scan", str(scan_root), "--format", "json", "--output", str(out_file)])
    assert code == 1
    payload = json.loads(out_file.read_text())
    assert payload["finding_count"] > 0


def test_cli_scan_fail_on_severity_none_always_zero(scan_root):
    code = main(["scan", str(scan_root), "--format", "json", "--fail-on-severity", "NONE"])
    assert code == 0


def test_cli_baseline_then_rescan_suppresses_findings(scan_root, capsys):
    baseline_path = scan_root / ".entropyauditor-baseline.json"
    code = main(["baseline", str(scan_root), "--output", str(baseline_path)])
    assert code == 0
    assert baseline_path.exists()

    capsys.readouterr()  # clear
    code = main(["scan", str(scan_root), "--format", "json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["finding_count"] == 0
    assert code == 0


def test_cli_init_writes_config(tmp_path):
    code = main(["init", str(tmp_path)])
    assert code == 0
    assert (tmp_path / ".entropyauditor.yml").exists()


def test_cli_init_refuses_overwrite_without_force(tmp_path):
    main(["init", str(tmp_path)])
    code = main(["init", str(tmp_path)])
    assert code == 2


def test_cli_rules_lists_rules(capsys):
    code = main(["rules"])
    assert code == 0
    out = capsys.readouterr().out
    assert "aws-access-key-id" in out
    assert "js-math-random" in out


def test_cli_min_severity_filter(scan_root, capsys):
    main(["scan", str(scan_root), "--format", "json", "--min-severity", "CRITICAL"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert all(f["severity"] == "CRITICAL" for f in payload["findings"])
