"""Command-line interface for remmap-a2a-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import audit_targets
from .mcp_server import serve as serve_mcp
from .report import render
from .rules import RULES, Finding, exceeds_threshold, write_baseline


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="remmap-a2a-audit",
        description="Zero-dependency security auditor for Agent-to-Agent (A2A) Agent Cards and multi-agent manifests.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit local A2A Agent Card files/directories or (with --live) HTTPS URLs.")
    p_audit.add_argument("targets", nargs="+", help="File(s), directory path(s), or HTTPS URL(s) (with --live).")
    p_audit.add_argument("--live", action="store_true", help="Enable SSRF-safe live HTTPS fetching of URLs.")
    p_audit.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds for --live (default: 10).")
    p_audit.add_argument("--format", dest="fmt", choices=("text", "json", "sarif"), default="text", help="Output format.")
    p_audit.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none"),
        default="error",
        help="Exit 2 if any finding meets or exceeds this severity (default: error).",
    )
    p_audit.add_argument("--baseline", help="Path to a baseline JSON file to suppress known findings.")
    p_audit.add_argument("--write-baseline", help="Write current finding fingerprints to a baseline JSON file.")
    p_audit.add_argument("--output", "-o", help="Write report to a file instead of stdout.")

    p_rules = sub.add_parser("list-rules", help="List all built-in A2A security rules.")
    p_rules.add_argument("--format", dest="fmt", choices=("text", "json"), default="text")

    sub.add_parser("mcp-server", help="Start the offline read-only stdio MCP server.")
    return p


def _cmd_list_rules(fmt: str) -> int:
    if fmt == "json":
        sys.stdout.write(json.dumps(RULES, indent=2, sort_keys=True) + "\n")
        return 0
    for rid, meta in RULES.items():
        sys.stdout.write(f"{rid:<7s} {meta['severity'].upper():<7s} [{meta['category']:<12s}] {meta['title']}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-rules":
        return _cmd_list_rules(args.fmt)

    if args.command == "mcp-server":
        return serve_mcp()

    if args.command == "audit":
        try:
            rep = audit_targets(
                args.targets,
                live=args.live,
                timeout=args.timeout,
                baseline_path=args.baseline,
            )
        except Exception as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1

        findings = [
            Finding(
                rule_id=f["rule_id"],
                severity=f["severity"],
                message=f["message"],
                path=f["path"],
                field=f.get("field"),
                remediation=f.get("remediation"),
            )
            for f in rep["findings"]
        ]

        if args.write_baseline:
            write_baseline(args.write_baseline, findings)

        out_text = render(rep, args.fmt)
        if args.output:
            Path(args.output).write_text(out_text, encoding="utf-8")
        else:
            sys.stdout.write(out_text)

        if exceeds_threshold(findings, args.fail_on):
            return 2
        return 0

    parser.print_help()
    return 1
