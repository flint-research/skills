#!/usr/bin/env python3
"""Offline review of authorized TON source and supplied ABI artifacts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ton_audit import SCHEMA_VERSION, VERSION
from ton_audit.inventory import compare, snapshot
from ton_audit.output import clock, write_run
from ton_audit.records import Evidence, json_text, redact
from ton_audit.review import read_findings, read_tests


def review(args):
    started = clock()
    book = Evidence(started)
    inputs, inventory, flow, state = snapshot(
        Path(args.project), args.source, args.abi, book, args.compiler_version
    )
    allowed = {name: inputs.files[name] for name in inventory["source_files"]}
    tests = read_tests(inputs.read(args.test_runs), book) if args.test_runs else []
    findings = read_findings(inputs.read(args.findings), allowed, book) if args.findings else []
    if not tests:
        inventory["coverage_gaps"].append("No protective regression results supplied.")
    output = Path(args.output_dir) if args.output_dir else inputs.root / ".flint" / "runs"
    destination = write_run(output, inventory, flow, state, findings, tests, inputs, book, started)
    return {"schema_version": SCHEMA_VERSION, "status": "written", "run_directory": str(destination),
            "declaration_differences": len(flow["declaration_differences"]), "finding_records": len(findings)}, 0


def diff(args):
    book = Evidence(clock())
    _, *old = snapshot(Path(args.before), args.old_source, args.old_abi, book)
    _, *new = snapshot(Path(args.after), args.new_source, args.new_abi, book)
    result = compare(old, new, book)
    return result, int(bool(result["changes"]))


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    sub = cli.add_subparsers(dest="command", required=True)
    p = sub.add_parser("review", help="inventory source or ABI and write an evidence-backed review run")
    p.add_argument("project", help="authorized project directory")
    p.add_argument("--source", action="append", default=[], help="project-relative TON source file or folder")
    p.add_argument("--abi", help="project-relative supported ABI JSON file")
    p.add_argument("--compiler-version", help="caller-supplied compiler version label")
    p.add_argument("--findings", help="project-relative reviewed findings JSON")
    p.add_argument("--test-runs", help="project-relative protective test records JSON")
    p.add_argument("--output-dir", help="parent directory for a new run")
    p.set_defaults(operation=review)
    p = sub.add_parser("diff", help="compare supplied source or ABI declarations for two versions")
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--old-source", action="append", default=[])
    p.add_argument("--new-source", action="append", default=[])
    p.add_argument("--old-abi")
    p.add_argument("--new-abi")
    p.set_defaults(operation=diff)
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result, code = args.operation(args)
    except (ValueError, OSError, RecursionError, OverflowError) as exc:
        print(json.dumps({"status": "invalid-or-unavailable", "error": redact(str(exc))}), file=sys.stderr)
        return 2
    print(json_text(result), end="")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
