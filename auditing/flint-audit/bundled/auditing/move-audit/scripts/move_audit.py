#!/usr/bin/env python3
"""Offline review of authorized Sui and Aptos Move source or supplied interface exports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from move_audit import SCHEMA_VERSION, VERSION
from move_audit.inventory import compare, snapshot
from move_audit.output import clock, write_run
from move_audit.records import Evidence, json_text, redact
from move_audit.review import read_findings, read_tests

DIALECTS = ("sui", "aptos")


def review(args):
    start = clock()
    book = Evidence(start)
    inputs, inventory, authority, layouts = snapshot(
        Path(args.project), args.dialect, args.source, args.abi, args.manifest, book
    )
    scope = {name: inputs.files[name] for name in inventory["source_files"]}
    tests = read_tests(inputs.read(args.test_runs), book) if args.test_runs else []
    findings = read_findings(inputs.read(args.findings), scope, book) if args.findings else []
    if not tests:
        inventory["coverage_gaps"].append("No protective regression results supplied.")
    output = Path(args.output_dir) if args.output_dir else inputs.root / ".flint" / "runs"
    run = write_run(output, inventory, authority, layouts, findings, tests, inputs, book, start)
    return {"schema_version": SCHEMA_VERSION, "status": "written", "run_directory": str(run),
            "declaration_differences": len(authority["declaration_differences"]), "finding_records": len(findings)}, 0


def diff(args):
    book = Evidence(clock())
    _, *old = snapshot(Path(args.before), args.dialect, args.old_source, args.old_abi, args.old_manifest, book)
    _, *new = snapshot(Path(args.after), args.dialect, args.new_source, args.new_abi, args.new_manifest, book)
    result = compare(old, new, book)
    return result, int(bool(result["changes"]))


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    commands = cli.add_subparsers(dest="command", required=True)
    check = commands.add_parser("review", help="inventory and write an evidence-backed run")
    check.add_argument("project")
    check.add_argument("--dialect", choices=DIALECTS, required=True)
    check.add_argument("--source", action="append", default=[], help="project-relative .move file or directory, repeatable")
    check.add_argument("--abi", action="append", default=[], help="project-relative supported ABI artifact, repeatable")
    check.add_argument("--manifest", help="project-relative Move.toml")
    check.add_argument("--findings", help="project-relative reviewed findings JSON")
    check.add_argument("--test-runs", help="project-relative protective regression records")
    check.add_argument("--output-dir", help="parent directory for a new audit run")
    check.set_defaults(operation=review)
    compare_command = commands.add_parser("diff", help="compare two local Move revisions")
    compare_command.add_argument("before")
    compare_command.add_argument("after")
    compare_command.add_argument("--dialect", choices=DIALECTS, required=True)
    for side in ("old", "new"):
        compare_command.add_argument(f"--{side}-source", action="append", default=[])
        compare_command.add_argument(f"--{side}-abi", action="append", default=[])
        compare_command.add_argument(f"--{side}-manifest")
    compare_command.set_defaults(operation=diff)
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result, status = args.operation(args)
    except (ValueError, OSError, RecursionError, OverflowError) as exc:
        print(json.dumps({"status": "invalid-or-unavailable", "error": redact(str(exc))}), file=sys.stderr)
        return 2
    print(json_text(result), end="")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
