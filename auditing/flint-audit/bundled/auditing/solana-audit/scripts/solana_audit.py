#!/usr/bin/env python3
"""Offline review of supplied Solana Rust source and Anchor artifacts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from solana_audit import SCHEMA_VERSION, VERSION
from solana_audit.inventory import differences, snapshot
from solana_audit.output import clock, write_run
from solana_audit.records import Evidence, json_text, redact
from solana_audit.review import read_findings, read_tests


def run_review(args):
    started = clock()
    evidence = Evidence(started)
    inputs, inventory, graph = snapshot(
        Path(args.project), args.source, args.idl, evidence, args.runtime_version, args.cargo_metadata, args.cargo_lock
    )
    scope = {name: inputs.files[name] for name in inventory["source_files"]}
    tests = read_tests(inputs.read(args.test_runs), evidence) if args.test_runs else []
    findings = read_findings(inputs.read(args.findings), scope, evidence) if args.findings else []
    if not tests:
        inventory["coverage_gaps"].append("No protective regression results supplied.")
    output = Path(args.output_dir) if args.output_dir else inputs.root / ".flint" / "runs"
    destination = write_run(output, inventory, graph, findings, tests, inputs, evidence, started)
    return {
        "schema_version": SCHEMA_VERSION, "status": "written", "run_directory": str(destination),
        "declaration_differences": len(graph["declaration_differences"]), "finding_records": len(findings),
    }, 0


def run_diff(args):
    evidence = Evidence(clock())
    _, old, _ = snapshot(Path(args.before), args.old_source, args.old_idl, evidence)
    _, new, _ = snapshot(Path(args.after), args.new_source, args.new_idl, evidence)
    found = differences(old, new)
    ids = sorted({ref for change in found for ref in change["evidence_ids"]})
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "differences-observed" if found else "same-reported-interface",
        "changes": found, "evidence": [evidence.rows[ref] for ref in ids],
        "limitations": [
            "Differences describe supplied interfaces and lexical declarations.",
            "Review compatibility for existing accounts, clients and upgrade authorities independently.",
        ],
    }, int(bool(found))


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    commands = cli.add_subparsers(dest="command", required=True)
    review = commands.add_parser("review", help="inventory scoped inputs and write an evidence-backed run")
    review.add_argument("project", help="authorized project directory")
    review.add_argument("--source", action="append", default=[], help="project-relative Rust file or folder, repeatable")
    review.add_argument("--idl", help="project-relative Anchor IDL JSON")
    cargo = review.add_mutually_exclusive_group()
    cargo.add_argument("--cargo-metadata", help="project-relative supplied Cargo metadata JSON, format version 1")
    cargo.add_argument("--cargo-lock", help="project-relative Cargo.lock")
    review.add_argument("--runtime-version", help="caller-supplied Solana runtime label")
    review.add_argument("--findings", help="project-relative reviewed findings JSON")
    review.add_argument("--test-runs", help="project-relative protective test results JSON")
    review.add_argument("--output-dir", help="parent directory for a new run directory")
    review.set_defaults(operation=run_review)
    diff = commands.add_parser("diff", help="compare IDLs and optionally supplied Rust declarations offline")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--old-idl", required=True)
    diff.add_argument("--new-idl", required=True)
    diff.add_argument("--old-source", action="append", default=[])
    diff.add_argument("--new-source", action="append", default=[])
    diff.set_defaults(operation=run_diff)
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result, status = args.operation(args)
    except (ValueError, OSError, RecursionError, OverflowError) as error:
        print(json.dumps({"status": "invalid-or-unavailable", "error": redact(str(error))}), file=sys.stderr)
        return 2
    print(json_text(result), end="")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
