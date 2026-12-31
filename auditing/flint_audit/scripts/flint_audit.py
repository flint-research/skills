#!/usr/bin/env python3
"""Plan, run and consolidate an authorized security audit with bundled Flint Research specialists."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036
    sys.exit("flint_audit.py needs Python 3.11 or later")
sys.dont_write_bytecode = True

from flint_audit import SCHEMA_VERSION, VERSION, doctor, helpers, report
from flint_audit.plan import STATUSES, check, create, load, load_checks
from flint_audit.recon import Classifier, supplied
from flint_audit.records import AuditError, redact, relative, write_json
from flint_audit.registry import Registry


def cmd_plan(args):
    run, plan = create(args.project, args.out, args.authorization, args.target, args.exclude, args.domain, args.full,
                       args.baseline, args.artifact)
    skipped = {name: row["note"] for name, row in load_checks(run).items() if row["status"] == "skipped"}
    return {"run": str(run), "status": plan["status"], "waves": plan["waves"], "bundle": plan["bundle"],
            "selected": {t["domain"]: [c["id"] for c in t["capabilities"]] for t in plan["tasks"]},
            "not_selected": {d["domain"]: d["reason"] for d in plan["domains"] if not d["selected"]},
            "skipped": skipped, "limitations": plan["limitations"]}, int(plan["status"] != "ready")


def cmd_run(args):
    run, plan, recon = load(args.run)
    classifier = Classifier(Registry())
    added = supplied(args.artifact, classifier) + supplied(args.prepared, classifier, "prepared")
    if added:
        for row in added:
            if Path(row["path"]).is_relative_to(run):
                row["origin"] = "prepared"
        paths = {row["path"] for row in added}
        recon["supplied"] = [row for row in recon["supplied"] if row["path"] not in paths] + added
        write_json(run / "recon.json", recon)
    rows = helpers.run_helpers(run, plan, recon, args.domain, 1 if args.sequential else args.jobs)
    return {"checks": rows}, int(any(row["status"] != "completed" for row in rows))


def cmd_record(args):
    run, plan, _ = load(args.run)
    known = load_checks(run)
    if args.check not in known:
        raise AuditError(f"unknown check {args.check}. Use one of {', '.join(known)}")
    if args.status == "completed" and not args.reviewer:
        raise AuditError("a completed check needs --reviewer")
    if args.status == "completed" and args.missing:
        raise AuditError("a check with missing input is not completed. Use --status incomplete")
    outputs = list(known[args.check]["outputs"]) if args.check.startswith("helper.") else []
    for value in args.output:
        path = Path(value).resolve()
        if not path.is_relative_to(run) or not (path / "run.json").is_file():
            raise AuditError("--output must be a specialist run directory inside this audit run")
        outputs.append(relative(path.relative_to(run).as_posix()))
    handoffs = []
    for value in args.handoff:
        domain, _, reason = value.partition("=")
        if domain not in Registry().specialists or not reason.strip():
            raise AuditError("--handoff takes DOMAIN=REASON")
        handoffs.append({"domain": domain, "reason": reason.strip()})
    return check(run, args.check, status=args.status, note=args.note, reviewer=args.reviewer,
                 outputs=list(dict.fromkeys(outputs)), handoffs=handoffs, missing_inputs=args.missing), 0


def cmd_report(args):
    run, plan, recon = load(args.run)
    result = report.write(run, plan, recon)
    return {"status": result["status"], "statement": result["statement"], "report": str(run / "report.md"),
            **{key: len(result[key]) for key in ("findings", "conflicts", "hypotheses", "rejected", "limitations")}}, int(result["status"] != "complete")


def cmd_doctor(_args):
    result = doctor.diagnose()
    return result, int(result["status"] != "ok")


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    commands = cli.add_subparsers(dest="command", required=True)
    p = commands.add_parser("plan", help="inventory the scope and select specialists")
    p.add_argument("project", help="authorized local project directory")
    p.add_argument("--authorization", required=True, help="who authorized the review and what it covers")
    p.add_argument("--out", required=True, help="parent directory for the audit run")
    p.add_argument("--target", action="append", default=[], help="project-relative path to include, repeatable")
    p.add_argument("--exclude", action="append", default=[], help="project-relative path to leave unread, repeatable")
    p.add_argument("--domain", action="append", default=[], help="review only this domain, repeatable")
    p.add_argument("--full", action="store_true", help="include domains with supporting evidence and the cross-cutting reviews")
    p.add_argument("--baseline", help="directory with the earlier revision, enables change reviews")
    p.add_argument("--artifact", action="append", default=[], help="supplied artifact outside the project, repeatable")
    p.set_defaults(operation=cmd_plan)
    p = commands.add_parser("run", help="run the bundled specialist CLIs on in-scope inputs")
    p.add_argument("run")
    p.add_argument("--domain", action="append", default=[], help="limit the pass to this domain, repeatable")
    p.add_argument("--artifact", action="append", default=[], help="artifact the user supplied, repeatable")
    p.add_argument("--prepared", action="append", default=[], help="findings, inventory or model written during this audit, repeatable")
    p.add_argument("--jobs", type=int, default=4, help="parallel specialist processes")
    p.add_argument("--sequential", action="store_true", help="run one specialist at a time")
    p.set_defaults(operation=cmd_run)
    p = commands.add_parser("record", help="record the result of one planned check")
    p.add_argument("run")
    p.add_argument("check")
    p.add_argument("--status", required=True, choices=STATUSES[1:])
    p.add_argument("--note", required=True, help="what was reviewed, or why the check did not finish")
    p.add_argument("--reviewer", help="who performed the check")
    p.add_argument("--output", action="append", default=[], help="specialist run directory inside this audit run")
    p.add_argument("--handoff", action="append", default=[], metavar="DOMAIN=REASON", help="work that belongs to another domain")
    p.add_argument("--missing", action="append", default=[], help="input that was not available")
    p.set_defaults(operation=cmd_record)
    p = commands.add_parser("report", help="consolidate all records into report.json and report.md")
    p.add_argument("run")
    p.set_defaults(operation=cmd_report)
    p = commands.add_parser("doctor", help="check the installed package, bundle and other cached plugins")
    p.set_defaults(operation=cmd_doctor)
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result, code = args.operation(args)
    except (AuditError, OSError) as error:
        print(json.dumps({"status": "error", "error": redact(str(error))}), file=sys.stderr)
        return 2
    print(json.dumps({"schema_version": SCHEMA_VERSION, **result}, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
