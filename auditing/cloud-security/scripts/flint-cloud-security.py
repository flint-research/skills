#!/usr/bin/env python3
"""Command-line interface to offline cloud review."""

import argparse
import json
import os
import platform
import re
import sys
import uuid
from pathlib import Path

from flint_cloud import PLUGIN_ID, SCHEMA_VERSION, VERSION
from flint_cloud.output import report, write_bundle
from flint_cloud.records import Evidence, checked_path, now, read
from flint_cloud.review import claims, collect, compare, packaged

FORMATS = ("terraform", "cloudformation", "kubernetes", "aws-policy")


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("review", "review supplied configuration"), ("diff", "compare two supplied artifacts")):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("--format", choices=FORMATS, required=True)
        if name == "diff":
            cmd.add_argument("--before", type=Path, required=True)
            cmd.add_argument("--after", type=Path, required=True)
        else:
            cmd.add_argument("--input", type=Path, required=True)
        cmd.add_argument("--out", type=Path, default=Path(".flint/runs"), help="parent of a new run directory")
        cmd.add_argument("--default-namespace", default="default", help="namespace for namespaced Kubernetes objects")
    return parser.parse_args()


def execute(args):
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", args.default_namespace):
        raise ValueError("default namespace must be a DNS label")
    clock = os.environ.get("SOURCE_DATE_EPOCH")
    epoch = int(clock) if clock is not None else None
    started = now(epoch)
    evidence = Evidence(started)
    is_diff = args.command == "diff"
    inputs = (("before", args.before), ("after", args.after)) if is_diff else (("current", args.input),)
    snapshots, listed = [], []
    for name, path in inputs:
        doc, sha256 = read(checked_path(path))
        snapshots.append(collect(doc, args.format, name, sha256, evidence, args.default_namespace))
        listed.append({"locator": f"input:{name}", "sha256": sha256,
                       "evidence_id": snapshots[-1]["artifact_ref"]})
    current = snapshots[-1]
    changes = compare(*snapshots) if is_diff else None
    run_id = "cloud-" + uuid.uuid4().hex
    coverage = set(current["gaps"])
    coverage.add("The review is limited to the supplied artifacts and the checks documented in the package.")
    if is_diff:
        coverage.update(snapshots[0]["gaps"])
        coverage.add("The diff compares supported declarations and can omit changes outside that projection.")
    run = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id, "plugin_id": PLUGIN_ID, "plugin_version": VERSION,
        "operation": args.command, "format": args.format, "inputs": listed, "started_at": started,
        "finished_at": now(epoch), "tools": {"python": platform.python_version()}, "status": "completed",
        "coverage_gaps": sorted(coverage),
    }
    files = {
        "run.json": run,
        "claims.json": packaged(claims(current["findings"])),
        "resources.json": packaged(current["resources"]),
        "iam-edges.json": packaged(current["edges"]),
        "posture-findings.json": packaged(current["findings"]),
        "config-diff.json": {"schema_version": SCHEMA_VERSION, "compared": is_diff, "records": changes or []},
    }
    target = write_bundle(args.out, run_id, files, evidence, report(run, current, changes))
    print(json.dumps({"status": "completed", "run_dir": str(target), "run_id": run_id}))
    return 0


def main():
    args = arguments()
    try:
        return execute(args)
    except (ValueError, RecursionError, OverflowError, OSError) as error:
        # Error values from the parser are fixed strings. OS and clock failures can contain user-supplied text.
        message = str(error) if type(error) is ValueError and str(error).startswith((
            "input ", "default namespace", "Terraform ", "CloudFormation ", "Kubernetes ",
            "AWS policy ", "resource count", "parent traversal", "symlink paths", "run directory",
            "IAM edge ", "evidence limit",
        )) else "cloud review could not read, process or write the supplied artifacts"
        print(json.dumps({"status": "error", "error": message}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
