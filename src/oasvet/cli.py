"""Command line entry point for oasvet."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, List, Optional

from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse, is_openapi, sort_findings
from .yamlmini import YamlError, parse_yaml

SPEC_SUFFIXES = (".json", ".yaml", ".yml")
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}


class SpecError(ValueError):
    pass


def load_spec(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise SpecError(f"cannot read: {exc}") from exc
    if path.lower().endswith(".json"):
        try:
            return json.loads(text)
        except ValueError as exc:
            raise SpecError(f"invalid JSON: {exc}") from exc
    try:
        documents = parse_yaml(text)
    except YamlError as exc:
        raise SpecError(str(exc)) from exc
    documents = [doc for doc in documents if doc is not None]
    if not documents:
        raise SpecError("empty document")
    return documents[0]


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(files):
                    if name.lower().endswith(SPEC_SUFFIXES):
                        paths.append(os.path.join(root, name))
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oasvet",
        description=(
            "Security review of OpenAPI 3.x and Swagger 2.0 documents: plain HTTP "
            "servers, missing or disabled security, weak auth schemes and path "
            "parameter mismatches."
        ),
    )
    parser.add_argument("targets", nargs="*", default=["."], help="spec files or a directory (default: current directory)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument("--list-rules", action="store_true", help="print every rule id and its severity, then exit")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    targets = expand_targets(args.targets)
    if not targets:
        print("oasvet: no spec files found", file=sys.stderr)
        return 2

    findings = []
    files_scanned = 0
    operations_scanned = 0
    for path in targets:
        try:
            spec = load_spec(path)
        except SpecError as exc:
            print(f"oasvet: {path}: {exc}", file=sys.stderr)
            continue
        if not is_openapi(spec):
            print(f"oasvet: {path}: not an OpenAPI or Swagger document", file=sys.stderr)
            continue
        files_scanned += 1
        file_findings, operation_count = analyse(spec)
        operations_scanned += operation_count
        for finding in file_findings:
            finding.source = os.path.basename(path)
            findings.append(finding)

    if files_scanned == 0:
        print("oasvet: no OpenAPI documents found", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, files_scanned, operations_scanned))
    else:
        print(render_text(findings, files_scanned, operations_scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
