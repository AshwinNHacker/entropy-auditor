"""
Configuration handling.

Config precedence (highest wins): CLI flags > .entropyauditor.yml in
the scan root > built-in defaults.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a declared dependency
    yaml = None

DEFAULT_EXCLUDE_DIRS = (
    ".git", "node_modules", "vendor", "dist", "build", "target",
    ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
    "coverage", ".idea", ".vscode", "egg-info",
)

DEFAULT_EXCLUDE_GLOBS = (
    "*.min.js", "*.min.css", "*.map", "*.lock", "package-lock.json",
    "yarn.lock", "*.svg", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico",
    "*.woff", "*.woff2", "*.ttf", "*.eot", "*.pdf", "*.zip", "*.tar",
    "*.gz", "*.exe", "*.dll", "*.so", "*.dylib", "*.pyc", "*.class",
    # The tool's own baseline/report artifacts are full of legitimate
    # high-entropy hex fingerprints -- never scan them as source.
    ".entropyauditor-baseline*.json", "*.entropyauditor-baseline*.json",
    "entropy-auditor-report.*",
)

DEFAULT_MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB

CONFIG_FILENAMES = (".entropyauditor.yml", ".entropyauditor.yaml")


@dataclass
class AuditConfig:
    exclude_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE_DIRS))
    exclude_globs: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE_GLOBS))
    exclude_paths: list[str] = field(default_factory=list)
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES
    entropy_min_length: int = 12
    entropy_thresholds: dict[str, float] = field(default_factory=lambda: {
        "base64": 4.5, "hex": 3.0, "base62": 4.0,
    })
    disabled_rules: list[str] = field(default_factory=list)
    fail_on_severity: str = "HIGH"  # exit non-zero if any finding >= this severity
    baseline_file: str | None = None
    context_window: int = 4

    def is_excluded(self, path: Path, root: Path) -> bool:
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path
        parts = rel.parts
        if any(part in self.exclude_dirs for part in parts):
            return True
        rel_str = str(rel)
        for pattern in self.exclude_globs:
            if fnmatch.fnmatch(rel_str, pattern) or fnmatch.fnmatch(path.name, pattern):
                return True
        for pattern in self.exclude_paths:
            if fnmatch.fnmatch(rel_str, pattern):
                return True
        return False

    @classmethod
    def load(cls, root: Path, overrides: dict | None = None) -> AuditConfig:
        cfg = cls()
        for filename in CONFIG_FILENAMES:
            candidate = root / filename
            if candidate.exists() and yaml is not None:
                try:
                    data = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
                except Exception:
                    data = {}
                cfg._merge(data)
                break
        if overrides:
            cfg._merge(overrides)
        return cfg

    def _merge(self, data: dict) -> None:
        for key in ("exclude_dirs", "exclude_globs", "exclude_paths", "disabled_rules"):
            if key in data and data[key] is not None:
                extra = data[key]
                current = getattr(self, key)
                setattr(self, key, list(dict.fromkeys(current + list(extra))))
        if "max_file_size_bytes" in data and data["max_file_size_bytes"] is not None:
            self.max_file_size_bytes = int(data["max_file_size_bytes"])
        if "entropy_min_length" in data and data["entropy_min_length"] is not None:
            self.entropy_min_length = int(data["entropy_min_length"])
        if "entropy_thresholds" in data and data["entropy_thresholds"] is not None:
            self.entropy_thresholds.update(data["entropy_thresholds"])
        if "fail_on_severity" in data and data["fail_on_severity"] is not None:
            self.fail_on_severity = str(data["fail_on_severity"]).upper()
        if "baseline_file" in data and data["baseline_file"] is not None:
            self.baseline_file = data["baseline_file"]
        if "context_window" in data and data["context_window"] is not None:
            self.context_window = int(data["context_window"])


DEFAULT_CONFIG_TEMPLATE = """\
# entropy-auditor configuration
# Place this file at the root of the repository you scan, named
# .entropyauditor.yml

# Extra directories to exclude, added to the built-in defaults
# (.git, node_modules, vendor, dist, build, venv, __pycache__, ...)
exclude_dirs: []

# Extra glob patterns to exclude (matched against filename and
# path relative to scan root)
exclude_globs: []

# Exact relative-path glob patterns to exclude, e.g. "tests/fixtures/*"
exclude_paths:
  - "tests/fixtures/*"

# Skip files larger than this (bytes). Large files are usually
# generated/vendored/binary and slow scans down for no benefit.
max_file_size_bytes: 2097152

# Minimum string length considered for entropy analysis
entropy_min_length: 12

# Shannon-entropy thresholds (bits/char) per charset. Raise to reduce
# false positives, lower to catch shorter/weaker secrets.
entropy_thresholds:
  base64: 4.5
  hex: 3.0
  base62: 4.0

# Rule IDs to disable entirely, e.g. ["js-insecure-uuid-lib"]
disabled_rules: []

# Minimum severity that causes `entropy-auditor scan` to exit non-zero.
# One of: LOW, MEDIUM, HIGH, CRITICAL
fail_on_severity: HIGH

# Path to a baseline file (created via `entropy-auditor baseline`) of
# findings to treat as accepted/known and suppress from future runs.
baseline_file: .entropyauditor-baseline.json

# Lines of surrounding context scanned for security-sensitive keywords
# (token, password, session, csrf, otp, ...) when deciding whether to
# escalate a weak-randomness finding's severity.
context_window: 4
"""
