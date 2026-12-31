#!/usr/bin/env python3
"""Validate and check an authorized local mathematical model."""

import argparse
import json
import os
import platform
import sys
import uuid
from pathlib import Path

from flint_formal import PLUGIN_ID, SCHEMA_VERSION, VERSION
from flint_formal.model import domain_size, parse
from flint_formal.records import (
    Evidence,
    load_model,
    now,
    source_records,
    verify_evidence,
    write_bundle,
)
from flint_formal.review import LIMITS, report, verify


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("validate", "prove"):
        cmd = commands.add_parser(command)
        cmd.add_argument("--model", required=True, type=Path)
        cmd.add_argument("--source-root", type=Path, help="root for mapped files, defaults to the model's directory")
        if command == "prove":
            cmd.add_argument("--engine", choices=("enumerate", "z3"), default="enumerate")
            cmd.add_argument("--timeout-ms", type=int, default=2000, help="per property wall-clock budget, 1–5000 ms")
            cmd.add_argument("--out", type=Path, default=Path(".flint/runs"))
    return parser.parse_args()


def execute(args):
    raw, sha = load_model(args.model)
    model = parse(raw)
    clock = os.environ.get("SOURCE_DATE_EPOCH")
    epoch = int(clock) if clock is not None else None
    started = now(epoch)
    evidence = Evidence(started)
    sources, inputs = source_records(model, args.source_root or args.model.parent, evidence)
    if args.command == "validate":
        checks = {
            prop.data["id"]: {engine: model.blocker(prop, engine) for engine in ("enumerate", "z3")}
            for prop in model.properties
        }
        return {"status": "validated", "model_sha256": sha, "finite_assignments": domain_size(model.variables, model.bounds),
                "search_bounds": model.bounds, "model_blockers": checks}
    if not 1 <= args.timeout_ms <= 5000:
        raise ValueError("timeout must be between 1 and 5000 milliseconds")
    ref = evidence.add("input:model", sha, "", "Read the supplied scoped model.", "artifact", LIMITS[0])
    files = verify(model, sha, ref, sources, evidence, args.engine, args.timeout_ms)
    run_id = "formal-" + uuid.uuid4().hex
    versions = sorted({r["engine_version"] for r in files["proof-runs.json"]["records"]
                       if r["engine_version"] is not None})
    run = {
        "schema_version": SCHEMA_VERSION, "plugin_id": PLUGIN_ID, "plugin_version": VERSION, "run_id": run_id,
        "started_at": started, "finished_at": now(epoch), "status": "completed",
        "engine": args.engine, "abstraction": model.abstraction, "variables": model.variables, "bounds": model.bounds,
        "inputs": [{"locator": "input:model", "path": None, "sha256": sha}, *inputs],
        "tools": {"python": platform.python_version(), "engine_versions": versions},
        "coverage_gaps": LIMITS, "execution": "local-solver-process",
    }
    verify_evidence(files, evidence)
    files["run.json"] = run
    run_dir = write_bundle(args.out, run_id, files, evidence, report(run, files))
    return {"status": "completed", "run_id": run_id, "run_dir": str(run_dir),
            "results": {r["property_id"]: r["status"] for r in files["proof-runs.json"]["records"]}}


def main():
    args = arguments()
    try:
        result = execute(args)
    except (ValueError, OSError, OverflowError, RecursionError) as error:
        detail = str(error)
        message = detail if type(error) is ValueError and detail.startswith((
            "model ", "input ", "a property ", "predicate ", "a bound ", "bound ", "source ", "mapped source ",
            "parent traversal", "symlink paths", "timeout ", "run directory", "a result ",
        )) else "formal verification could not read, process or write the supplied model"
        print(json.dumps({"status": "error", "error": message}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
