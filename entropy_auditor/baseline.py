"""
Baseline support: snapshot current findings' fingerprints so future
scans can suppress already-triaged/accepted results, similar to
`detect-secrets audit` baselines. This keeps CI green after a team
has reviewed existing findings, while still catching *new* ones.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .scanner import Finding


def write_baseline(findings: list[Finding], path: Path) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "version": 1,
        "fingerprints": sorted({f.fingerprint for f in findings}),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> set[str]:
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return set()
    return set(data.get("fingerprints", []))


def apply_baseline(findings: list[Finding], baseline_fingerprints: set[str]) -> list[Finding]:
    if not baseline_fingerprints:
        return findings
    return [f for f in findings if f.fingerprint not in baseline_fingerprints]
