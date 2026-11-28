#!/usr/bin/env python3
"""Review a local Secure Architecture design or compare two snapshots."""

import argparse
import json
import os
import platform
import sys
import uuid
from pathlib import Path

from flint_architecture import PLUGIN_ID, SCHEMA_VERSION, VERSION
from flint_architecture.compare import compare
from flint_architecture.diagram import reconcile
from flint_architecture.model import load
from flint_architecture.records import Evidence, now, verify_evidence, write_bundle
from flint_architecture.report import plans, summary
from flint_architecture.review import inspect

GAPS = [
    "Input describes supplied design declarations and assumptions.",
    "Runtime control enforcement and source-to-design correspondence require separate evidence.",
    "The threat register covers the package's fixed STRIDE-style design questions.",
]


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    review = commands.add_parser("review")
    review.add_argument("--design", required=True, type=Path)
    review.add_argument("--diagram", type=Path)
    review.add_argument("--source-root", type=Path)
    diff = commands.add_parser("diff")
    for side in ("before", "after"):
        diff.add_argument(f"--{side}", required=True, type=Path)
        diff.add_argument(f"--{side}-diagram", type=Path)
        diff.add_argument(f"--{side}-source-root", type=Path)
    for command in (review, diff):
        command.add_argument("--out", type=Path, default=Path(".flint/runs"))
    return parser.parse_args()


def package(rows):
    return {"schema_version": SCHEMA_VERSION, "records": rows}


def snapshot(path, root, diagram, side, evidence):
    model = load(path, root or path.parent, side, evidence)
    rows, refs = reconcile(diagram, side, model, evidence)
    return model, inspect(model, rows, refs)


def execute(args):
    clock = os.environ.get("SOURCE_DATE_EPOCH")
    epoch = int(clock) if clock is not None else None
    started = now(epoch)
    evidence = Evidence(started)
    gaps = list(GAPS)
    if args.command == "diff":
        left, prior = snapshot(args.before, args.before_source_root, args.before_diagram, "before", evidence)
        model, view = snapshot(args.after, args.after_source_root, args.after_diagram, "after", evidence)
        if left.system != model.system:
            raise ValueError("design snapshots must have the same system identifier")
        changes = list(compare(prior, view, left.artifact_ref, model.artifact_ref))
        inputs = [*left.inputs, *model.inputs]
        gaps.append("Diff scope is the normalized design records and derived decisions for the two supplied snapshots.")
        if any(row["status"] not in {"matched", "matched-node"} for row in prior["diagram"]):
            gaps.append("Some before-diagram lines need reconciliation with the before design model.")
    else:
        model, view = snapshot(args.design, args.source_root, args.diagram, "current", evidence)
        changes = None
        inputs = model.inputs
    if not view["boundaries"]:
        gaps.append("The reviewed snapshot supplies no directed flows.")
    if not view["diagram"]:
        gaps.append("No diagram lines were reconciled for the reviewed snapshot.")
    elif any(row["status"] not in {"matched", "matched-node"} for row in view["diagram"]):
        gaps.append("Some diagram lines need reconciliation with the design model.")
    if model.protocol is not None:
        gaps.append("Protocol requirement handoffs describe candidate predicates and review objectives.")
    run_id = "architecture-" + uuid.uuid4().hex
    run = {
        "schema_version": SCHEMA_VERSION, "plugin_id": PLUGIN_ID, "plugin_version": VERSION,
        "run_id": run_id, "operation": args.command, "status": "completed", "started_at": started,
        "finished_at": now(epoch), "tools": {"python": platform.python_version()},
        "inputs": inputs, "coverage_gaps": gaps,
    }
    claims = [{
        "claim_id": "C-" + row["id"][2:], "claim_type": "architecture_control_review",
        "threat_id": row["id"], "verdict": "unknown" if row["status"] == "unresolved" else "observed",
        "confidence_rationale": f"The supplied design review recorded status {row['status']}.",
        "reviewer": PLUGIN_ID, "evidence_ids": row["evidence_ids"],
    } for row in view["threats"]]
    architecture = {"schema_version": SCHEMA_VERSION, **view["model"], "evidence_ids": [model.artifact_ref]}
    files = {
        "run.json": run, "architecture.json": architecture,
        "trust-boundaries.json": package(view["boundaries"]), "threat-register.json": package(view["threats"]),
        "decisions.json": package(view["decisions"]), "diagram-reconciliation.json": package(view["diagram"]),
        "protocol-traceability.json": package(view["trace"]), "claims.json": package(claims),
        "architecture-diff.json": {"schema_version": SCHEMA_VERSION, "compared": changes is not None,
                                   "records": changes or []},
    }
    verify_evidence(files, evidence)
    markdown = {**plans(view), "report.md": summary(view, changes, gaps)}
    target = write_bundle(args.out, run_id, files, evidence, markdown)
    return {"status": "completed", "run_id": run_id, "run_dir": str(target),
            "threat_count": len(view["threats"]), "decision_count": len(view["decisions"])}


def main():
    args = arguments()
    try:
        result = execute(args)
    except (ValueError, OSError, OverflowError, RecursionError) as error:
        detail = str(error)
        message = detail if type(error) is ValueError and detail.startswith((
            "design ", "input ", "source ", "diagram ", "parent traversal", "symlink paths", "run directory", "a result ",
        )) else "architecture review could not read, process or write the supplied artifacts"
        print(json.dumps({"status": "error", "error": message}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
