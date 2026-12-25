"""Command-line interface for remmap-k8s-iac-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import audit_paths
from .mcp_server import serve as serve_mcp
from .report import render
from .rules import RULES, Finding, exceeds_threshold, write_baseline


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="remmap-k8s-iac-audit",
        description="Offline, zero-dependency security auditor for Kubernetes manifests, Helm values, Terraform IaC, Dockerfiles, and Docker Compose.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit Kubernetes, Helm, Terraform, Dockerfile, or Docker Compose files/directories.")
    p_audit.add_argument("paths", nargs="+", help="File(s) or directory path(s) to audit.")
    p_audit.add_argument(
        "--kind",
        choices=("auto", "k8s", "helm", "terraform", "dockerfile", "compose"),
        default="auto",
        help="Configuration type (default: auto).",
    )
    p_audit.add_argument(
        "--format",
        dest="fmt",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    p_audit.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none"),
        default="error",
        help="Exit 2 if any finding is at or above this severity (default: error).",
    )
    p_audit.add_argument("--baseline", help="Path to a baseline JSON file to suppress known findings.")
    p_audit.add_argument("--write-baseline", help="Write current finding fingerprints to a baseline JSON file.")
    p_audit.add_argument(
        "--no-inline-ignore",
        action="store_true",
        help="Disable '# remmap:ignore <RULE>' inline suppression comments.",
    )
    p_audit.add_argument("--output", "-o", help="Write report to a file instead of stdout.")

    p_rules = sub.add_parser("list-rules", help="List all built-in security rules.")
    p_rules.add_argument("--format", dest="fmt", choices=("text", "json"), default="text")

    sub.add_parser("mcp-server", help="Start the offline read-only stdio MCP server.")
    return p


def _cmd_list_rules(fmt: str) -> int:
    if fmt == "json":
        sys.stdout.write(json.dumps(RULES, indent=2, sort_keys=True) + "\n")
        return 0
    for rid, meta in RULES.items():
        sys.stdout.write(f"{rid:<7s} {meta['severity'].upper():<7s} [{meta['category']:<10s}] {meta['title']}\n")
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
            rep = audit_paths(
                args.paths,
                kind=args.kind,
                allow_inline_ignore=not args.no_inline_ignore,
                baseline_path=args.baseline,
            )
        except FileNotFoundError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        except Exception as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1

        findings = [
            Finding(
                rule_id=f["rule_id"],
                severity=f["severity"],
                message=f["message"],
                path=f["path"],
                line=f.get("line"),
                resource=f.get("resource"),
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
