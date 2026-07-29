"""
Core scanning engine: walks a directory tree, applies the secret-
pattern ruleset, the entropy heuristic, and the weak-randomness
ruleset to every text file found, and produces a flat list of
Finding objects.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .config import AuditConfig
from .entropy import DEFAULT_THRESHOLDS, Charset, analyze_line
from .secret_patterns import SECRET_PATTERNS
from .weak_rng_patterns import (
    LANGUAGE_BY_EXTENSION,
    SECURITY_CONTEXT_KEYWORDS,
    patterns_for_language,
)

SEVERITY_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}

_INLINE_ALLOWLIST_MARKER = re.compile(r"entropy-auditor:\s*ignore\b", re.IGNORECASE)


@dataclass
class Finding:
    rule_id: str
    category: str  # "secret" | "entropy" | "weak-rng"
    severity: str
    file: str
    line: int
    column: int
    description: str
    snippet: str
    recommendation: str = ""
    matched_value_redacted: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable identifier used for baseline suppression -- based on
        rule, file, and line content (not absolute line number) so
        that findings survive unrelated edits elsewhere in the file."""
        h = hashlib.sha256()
        h.update(self.rule_id.encode())
        h.update(b"|")
        h.update(self.file.encode())
        h.update(b"|")
        h.update(self.snippet.strip().encode())
        return h.hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "description": self.description,
            "snippet": self.snippet,
            "recommendation": self.recommendation,
            "matched_value_redacted": self.matched_value_redacted,
            "fingerprint": self.fingerprint,
        }


def redact(value: str, keep: int = 4) -> str:
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}{'*' * (len(value) - keep * 2)}{value[-keep:]}"


def _has_security_context(lines: list[str], line_index: int, window: int) -> bool:
    start = max(0, line_index - window)
    end = min(len(lines), line_index + window + 1)
    chunk = "\n".join(lines[start:end]).lower()
    return any(kw in chunk for kw in SECURITY_CONTEXT_KEYWORDS)


def _escalate(base_severity: str, escalated: bool) -> str:
    if not escalated:
        return base_severity
    idx = min(SEVERITY_RANK[base_severity] + 1, len(SEVERITY_ORDER) - 1)
    return SEVERITY_ORDER[idx]


def _is_binary(sample: bytes) -> bool:
    if b"\x00" in sample:
        return True
    text_chars = bytes(range(32, 127)) + b"\n\r\t\f\b"
    nontext = sample.translate(None, text_chars)
    return len(nontext) / max(len(sample), 1) > 0.30


def iter_source_files(root: Path, config: AuditConfig):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if config.is_excluded(path, root):
            continue
        try:
            if path.stat().st_size > config.max_file_size_bytes:
                continue
            if path.stat().st_size == 0:
                continue
        except OSError:
            continue
        try:
            with open(path, "rb") as fh:
                sample = fh.read(4096)
        except OSError:
            continue
        if _is_binary(sample):
            continue
        yield path


def scan_file(path: Path, root: Path, config: AuditConfig) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    lines = text.splitlines()
    rel_path = str(path.relative_to(root))
    ext = path.suffix.lower()
    language = LANGUAGE_BY_EXTENSION.get(ext)
    weak_rng_rules = patterns_for_language(language) if language else []

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if _INLINE_ALLOWLIST_MARKER.search(line):
            continue

        # 1. Known secret-format patterns
        for pattern in SECRET_PATTERNS:
            if pattern.id in config.disabled_rules:
                continue
            for m in re.finditer(pattern.regex, line):
                value = m.group(1) if m.groups() else m.group(0)
                findings.append(Finding(
                    rule_id=pattern.id,
                    category="secret",
                    severity=pattern.severity,
                    file=rel_path,
                    line=line_no,
                    column=m.start() + 1,
                    description=pattern.description,
                    snippet=line.strip()[:200],
                    matched_value_redacted=redact(value),
                ))

        # 2. Generic high-entropy string literals
        if "entropy-high-string" not in config.disabled_rules:
            thresholds = {
                Charset.BASE64: config.entropy_thresholds.get("base64", DEFAULT_THRESHOLDS[Charset.BASE64]),
                Charset.HEX: config.entropy_thresholds.get("hex", DEFAULT_THRESHOLDS[Charset.HEX]),
                Charset.BASE62: config.entropy_thresholds.get("base62", DEFAULT_THRESHOLDS[Charset.BASE62]),
            }
            for result in analyze_line(line, thresholds=thresholds, min_length=config.entropy_min_length):
                escalated = _has_security_context(lines, idx, config.context_window)
                severity = "HIGH" if escalated else "MEDIUM"
                findings.append(Finding(
                    rule_id="entropy-high-string",
                    category="entropy",
                    severity=severity,
                    file=rel_path,
                    line=line_no,
                    column=line.find(result.value) + 1,
                    description=(
                        f"High-entropy {result.charset.value} string literal "
                        f"({result.entropy:.2f} bits/char, threshold {result.threshold:.2f})"
                        + (" near security-sensitive context" if escalated else "")
                    ),
                    snippet=line.strip()[:200],
                    recommendation="If this is a real credential, move it to a secrets manager / environment "
                                   "variable and rotate it. If it is a non-secret constant (hash, fixture, test "
                                   "vector), silence with `# entropy-auditor: ignore`.",
                    matched_value_redacted=redact(result.value),
                ))

        # 3. Weak randomness sources
        for pattern in weak_rng_rules:
            if pattern.id in config.disabled_rules:
                continue
            for m in re.finditer(pattern.regex, line):
                escalated = _has_security_context(lines, idx, config.context_window)
                severity = _escalate(pattern.base_severity, escalated)
                findings.append(Finding(
                    rule_id=pattern.id,
                    category="weak-rng",
                    severity=severity,
                    file=rel_path,
                    line=line_no,
                    column=m.start() + 1,
                    description=pattern.description + (
                        " -- used in a security-sensitive context (token/password/session/etc. nearby)"
                        if escalated else ""
                    ),
                    snippet=line.strip()[:200],
                    recommendation=pattern.recommendation,
                ))

    return findings


def scan_directory(root: Path, config: AuditConfig) -> list[Finding]:
    all_findings: list[Finding] = []
    for path in iter_source_files(root, config):
        all_findings.extend(scan_file(path, root, config))
    all_findings.sort(key=lambda f: (f.file, f.line, f.column))
    return all_findings


def filter_by_min_severity(findings: list[Finding], min_severity: str) -> list[Finding]:
    threshold = SEVERITY_RANK.get(min_severity.upper(), 0)
    return [f for f in findings if SEVERITY_RANK.get(f.severity, 0) >= threshold]
