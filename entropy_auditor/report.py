"""
Report rendering in multiple formats:

- console: human-readable colored table, grouped by severity
- json: machine-readable, for downstream tooling
- sarif: SARIF 2.1.0, for GitHub Code Scanning / other SARIF viewers
- html: standalone HTML report for sharing with non-CLI stakeholders
"""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .scanner import SEVERITY_ORDER, SEVERITY_RANK, Finding

_SEVERITY_COLOR = {
    "CRITICAL": "\033[97;41m",  # white on red
    "HIGH": "\033[91m",         # red
    "MEDIUM": "\033[93m",       # yellow
    "LOW": "\033[94m",          # blue
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def render_console(findings: list[Finding], root: Path, use_color: bool = True) -> str:
    lines: list[str] = []

    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if use_color else text

    counts = Counter(f.severity for f in findings)
    total = len(findings)

    lines.append(c(_BOLD, f"entropy-auditor v{__version__} — scan of {root}"))
    lines.append("")

    if total == 0:
        lines.append(c(_SEVERITY_COLOR.get('LOW', ''), "No findings. ✅"))
        return "\n".join(lines)

    by_severity: dict[str, list[Finding]] = {s: [] for s in SEVERITY_ORDER}
    for f in findings:
        by_severity.setdefault(f.severity, []).append(f)

    for severity in reversed(SEVERITY_ORDER):
        group = by_severity.get(severity, [])
        if not group:
            continue
        color = _SEVERITY_COLOR.get(severity, "")
        lines.append(c(_BOLD, c(color, f"── {severity} ({len(group)}) ──")))
        for f in group:
            cat_tag = {"secret": "SECRET", "entropy": "ENTROPY", "weak-rng": "WEAK-RNG"}.get(f.category, f.category.upper())
            lines.append(f"  {c(color, f'[{cat_tag}]')} {c(_BOLD, f.rule_id)}  {f.file}:{f.line}:{f.column}")
            lines.append(f"    {f.description}")
            lines.append(f"    {c(_DIM, '| ' + f.snippet)}")
            if f.matched_value_redacted:
                lines.append(f"    {c(_DIM, 'value: ' + f.matched_value_redacted)}")
            if f.recommendation:
                lines.append(f"    {c(_DIM, '→ ' + f.recommendation)}")
            lines.append("")

    summary_parts = [f"{count} {sev}" for sev, count in sorted(counts.items(), key=lambda kv: -SEVERITY_RANK[kv[0]])]
    lines.append(c(_BOLD, f"Summary: {total} finding(s) — " + ", ".join(summary_parts)))
    return "\n".join(lines)


def render_json(findings: list[Finding], root: Path) -> str:
    payload = {
        "tool": "entropy-auditor",
        "version": __version__,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def render_sarif(findings: list[Finding], root: Path) -> str:
    rule_ids = sorted({f.rule_id for f in findings})
    rules = [
        {
            "id": rid,
            "shortDescription": {"text": rid},
            "defaultConfiguration": {"level": "warning"},
        }
        for rid in rule_ids
    ]
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.description},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line, "startColumn": max(f.column, 1)},
                }
            }],
            "properties": {"severity": f.severity, "category": f.category},
        })
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "entropy-auditor",
                    "version": __version__,
                    "informationUri": "https://github.com/example/entropy-auditor",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>entropy-auditor report</title>
<style>
  :root {{
    --bg: #0f1117; --panel: #171a23; --text: #e6e6e6; --dim: #9aa0ac;
    --critical: #ff4d6d; --high: #ff8c42; --medium: #ffd166; --low: #4dabf7;
    --border: #2a2e3a;
  }}
  body {{ background: var(--bg); color: var(--text); font-family: -apple-system, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 2rem; }}
  h1 {{ font-size: 1.4rem; margin-bottom: .25rem; }}
  .meta {{ color: var(--dim); font-size: .85rem; margin-bottom: 1.5rem; }}
  .summary {{ display: flex; gap: .75rem; margin-bottom: 1.5rem; flex-wrap: wrap; }}
  .pill {{ padding: .35rem .75rem; border-radius: 999px; font-size: .8rem; font-weight: 600; }}
  .pill.CRITICAL {{ background: var(--critical); color: #1a0008; }}
  .pill.HIGH {{ background: var(--high); color: #1a0800; }}
  .pill.MEDIUM {{ background: var(--medium); color: #1a1500; }}
  .pill.LOW {{ background: var(--low); color: #001526; }}
  .finding {{ background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--border);
              border-radius: 6px; padding: .9rem 1.1rem; margin-bottom: .75rem; }}
  .finding.CRITICAL {{ border-left-color: var(--critical); }}
  .finding.HIGH {{ border-left-color: var(--high); }}
  .finding.MEDIUM {{ border-left-color: var(--medium); }}
  .finding.LOW {{ border-left-color: var(--low); }}
  .finding-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; flex-wrap: wrap; }}
  .rule {{ font-weight: 700; }}
  .loc {{ color: var(--dim); font-size: .82rem; font-family: ui-monospace, monospace; }}
  .desc {{ margin: .4rem 0 .3rem; }}
  .snippet {{ background: #0b0d12; border-radius: 4px; padding: .5rem .7rem; font-family: ui-monospace, "SF Mono", monospace;
              font-size: .82rem; color: #c7cad1; overflow-x: auto; white-space: pre; }}
  .rec {{ color: var(--dim); font-size: .82rem; margin-top: .4rem; }}
  .cat {{ display: inline-block; font-size: .68rem; letter-spacing: .05em; text-transform: uppercase;
          border: 1px solid var(--border); border-radius: 4px; padding: .1rem .4rem; margin-right: .4rem; color: var(--dim); }}
  h2 {{ font-size: 1rem; color: var(--dim); text-transform: uppercase; letter-spacing: .05em; margin: 1.75rem 0 .75rem; }}
</style>
</head>
<body>
<h1>entropy-auditor report</h1>
<div class="meta">{root} &middot; generated {generated} &middot; entropy-auditor v{version}</div>
<div class="summary">{summary_pills}</div>
{sections}
</body>
</html>
"""


def render_html(findings: list[Finding], root: Path) -> str:
    counts = Counter(f.severity for f in findings)
    summary_pills = "".join(
        f'<span class="pill {sev}">{counts[sev]} {sev}</span>'
        for sev in reversed(SEVERITY_ORDER) if counts.get(sev)
    ) or '<span class="pill LOW">0 findings</span>'

    by_severity: dict[str, list[Finding]] = {s: [] for s in SEVERITY_ORDER}
    for f in findings:
        by_severity.setdefault(f.severity, []).append(f)

    sections = []
    for severity in reversed(SEVERITY_ORDER):
        group = by_severity.get(severity, [])
        if not group:
            continue
        sections.append(f"<h2>{severity} ({len(group)})</h2>")
        for f in group:
            sections.append(f"""
<div class="finding {severity}">
  <div class="finding-head">
    <div><span class="cat">{html.escape(f.category)}</span><span class="rule">{html.escape(f.rule_id)}</span></div>
    <div class="loc">{html.escape(f.file)}:{f.line}:{f.column}</div>
  </div>
  <div class="desc">{html.escape(f.description)}</div>
  <div class="snippet">{html.escape(f.snippet)}</div>
  {'<div class="rec">→ ' + html.escape(f.recommendation) + '</div>' if f.recommendation else ''}
</div>""")

    return _HTML_TEMPLATE.format(
        root=html.escape(str(root)),
        generated=datetime.now(timezone.utc).isoformat(),
        version=__version__,
        summary_pills=summary_pills,
        sections="\n".join(sections) if sections else "<p>No findings. ✅</p>",
    )


RENDERERS = {
    "console": render_console,
    "json": render_json,
    "sarif": render_sarif,
    "html": render_html,
}
