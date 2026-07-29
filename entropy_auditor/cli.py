"""
Command-line interface for entropy-auditor.

Subcommands:
    scan        Scan a directory and report findings
    baseline    Snapshot current findings as an accepted baseline
    init        Write a starter .entropyauditor.yml config file
    rules       List all built-in detection rules
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .baseline import apply_baseline, load_baseline, write_baseline
from .config import DEFAULT_CONFIG_TEMPLATE, AuditConfig
from .report import RENDERERS
from .scanner import SEVERITY_RANK, filter_by_min_severity, scan_directory
from .secret_patterns import SECRET_PATTERNS
from .weak_rng_patterns import WEAK_RNG_PATTERNS


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="entropy-auditor",
        description="Audit source code for hardcoded secrets AND weak/predictable randomness sources.",
    )
    parser.add_argument("--version", action="version", version=f"entropy-auditor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a directory for secrets and weak randomness")
    scan_p.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory)")
    scan_p.add_argument("--format", choices=list(RENDERERS.keys()), default="console", help="Output format")
    scan_p.add_argument("--output", "-o", help="Write report to this file instead of stdout")
    scan_p.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default="LOW",
                         help="Only report findings at or above this severity")
    scan_p.add_argument("--fail-on-severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"], default=None,
                         help="Exit non-zero if any finding at/above this severity is found "
                              "(default: from config, or HIGH)")
    scan_p.add_argument("--no-baseline", action="store_true", help="Ignore the configured baseline file")
    scan_p.add_argument("--no-color", action="store_true", help="Disable ANSI color in console output")
    scan_p.add_argument("--disable-rule", action="append", default=[], metavar="RULE_ID",
                         help="Disable a rule by ID (repeatable)")
    scan_p.add_argument("--config", help="Path to a config YAML file (overrides auto-discovery)")

    baseline_p = sub.add_parser("baseline", help="Write current findings as an accepted baseline")
    baseline_p.add_argument("path", nargs="?", default=".", help="Directory to scan")
    baseline_p.add_argument("--output", "-o", default=".entropyauditor-baseline.json",
                             help="Baseline file to write (default: .entropyauditor-baseline.json)")

    init_p = sub.add_parser("init", help="Write a starter .entropyauditor.yml in the target directory")
    init_p.add_argument("path", nargs="?", default=".", help="Directory to write config into")
    init_p.add_argument("--force", action="store_true", help="Overwrite an existing config file")

    rules_p = sub.add_parser("rules", help="List all built-in detection rules")
    rules_p.add_argument("--category", choices=["secret", "weak-rng", "all"], default="all")

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"error: path does not exist: {root}", file=sys.stderr)
        return 2

    config = AuditConfig.load(root, overrides={"disabled_rules": args.disable_rule} if args.disable_rule else None)
    if args.config:
        import yaml
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        config._merge(data)
        if args.disable_rule:
            config._merge({"disabled_rules": args.disable_rule})

    findings = scan_directory(root, config)

    if not args.no_baseline:
        baseline_path = root / (config.baseline_file or ".entropyauditor-baseline.json")
        fingerprints = load_baseline(baseline_path)
        findings = apply_baseline(findings, fingerprints)

    findings = filter_by_min_severity(findings, args.min_severity)

    renderer = RENDERERS[args.format]
    use_color = (not args.no_color) and args.format == "console" and sys.stdout.isatty()
    if args.format == "console":
        output = renderer(findings, root, use_color=use_color)
    else:
        output = renderer(findings, root)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(output)

    fail_on = args.fail_on_severity or config.fail_on_severity
    if fail_on == "NONE":
        return 0
    threshold = SEVERITY_RANK.get(fail_on.upper(), SEVERITY_RANK["HIGH"])
    if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
        return 1
    return 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    config = AuditConfig.load(root)
    findings = scan_directory(root, config)
    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = root / out_path
    write_baseline(findings, out_path)
    print(f"Baseline written to {out_path} ({len(findings)} finding(s) accepted).")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    target = root / ".entropyauditor.yml"
    if target.exists() and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 2
    target.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
    print(f"Wrote {target}")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.category in ("secret", "all"):
        print(f"Secret-format rules ({len(SECRET_PATTERNS)}):")
        for p in SECRET_PATTERNS:
            print(f"  {p.id:32s} [{p.severity:8s}] {p.description}")
        print()
    if args.category in ("weak-rng", "all"):
        print(f"Weak-randomness rules ({len(WEAK_RNG_PATTERNS)}):")
        for p in WEAK_RNG_PATTERNS:
            print(f"  {p.id:32s} [{p.language:10s}] {p.description}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "scan": _cmd_scan,
        "baseline": _cmd_baseline,
        "init": _cmd_init,
        "rules": _cmd_rules,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
