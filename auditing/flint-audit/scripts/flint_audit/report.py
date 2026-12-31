"""Write the unified report from the plan, check records and consolidated claims."""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from pathlib import Path

from . import PLUGIN_ID, SCHEMA_VERSION, VERSION
from .consolidate import PREPARED, SEVERITIES, Scope, collect, consolidate
from .plan import load_checks
from .records import AuditError, now, redact, validate, write_json, write_text
from .registry import Registry

DISCLAIMER = ("This report covers the listed scope and checks. It does not establish that the project is secure, "
              "and an empty findings section is not evidence of safety.")
UNFINISHED = ("pending", "incomplete", "failed", "unavailable")


def _detail(row) -> str:
    missing = "; ".join(x.rstrip(".") for x in row["missing_inputs"])
    return " ".join(x for x in (row["note"], missing and f"Missing: {missing}.") if x)


def build(run: Path, plan: dict, recon: dict) -> tuple[dict, list[dict]]:
    registry = Registry()
    scope = Scope(plan, recon)
    collected = collect(run, plan, recon, scope)
    tools = {name.casefold() for row in registry.data["plugins"] for name in (row["id"], row["package_name"])}
    results = consolidate(collected, run, scope, tools)
    checks = load_checks(run)
    selected = {task["domain"] for task in plan["tasks"]}
    limitations = list(plan["limitations"])
    if plan["status"] != "ready":
        limitations.append(f"Planning ended as {plan['status']}: no specialist domain was selected.")
    if scope.changed:
        limitations.append(f"{len(scope.changed)} reviewed file(s) changed after planning, including {scope.changed[0]}. "
                           "Evidence that cites them is no longer verified.")
    pending = [name for name, row in checks.items() if row["status"] == "pending"]
    if pending:
        limitations.append(f"{len(pending)} planned check(s) have no recorded result: {', '.join(pending)}.")
    for name, row in checks.items():
        if row["status"] in UNFINISHED and name not in pending:
            limitations.append(f"{name} is {row['status']}: {_detail(row) or 'No detail recorded.'}")
        limitations += [f"{name} handed work to {h['domain']}, which is not in this audit: {h['reason']}"
                        for h in row["handoffs"] if h["domain"] not in selected]
    limitations += collected["gaps"]
    limitations += [f"{run_['label']}: {gap}" for run_ in collected["runs"] for gap in run_["coverage_gaps"]]
    unfinished = [name for name, row in checks.items() if row["status"] in UNFINISHED]
    conflicts = [row["id"] for row in results if row["verdict"] == "conflicted"]
    complete = plan["status"] == "ready" and not (unfinished or conflicts or scope.changed or collected["gaps"])
    buckets = {name: [row for row in results if row["verdict"] == verdict] for name, verdict in
               (("findings", "supported"), ("conflicts", "conflicted"), ("hypotheses", "unverified"), ("rejected", "rejected"))}
    counts = Counter(row["severity"] for row in buckets["findings"])
    total = len(buckets["findings"])
    statement = (f"{total} supported finding(s): " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s]) + "."
                 if total else "No supported findings were recorded.")
    if not complete:
        statement += " The audit is incomplete, so unreviewed areas may contain issues."
    report = {
        "schema_version": SCHEMA_VERSION, "plugin_id": PLUGIN_ID, "plugin_version": VERSION, "run_id": plan["run_id"],
        "generated_at": now(), "status": "complete" if complete else "incomplete", "statement": statement, "disclaimer": DISCLAIMER,
        "authorization": plan["authorization"],
        "scope": {"project": Path(plan["scope"]["project"]).name, "targets": plan["scope"]["targets"],
                  "excluded": plan["scope"]["excluded"], "baseline": plan["scope"]["baseline"] is not None},
        "revision": plan["revision"], "mode": plan["mode"], "domains": plan["domains"],
        "coverage": {"files_in_scope": len(recon["files"]), "paths_not_read": len(recon["skipped"]),
                     "unsupported": recon["unsupported"], "checks": list(checks.values()), "specialist_runs": collected["runs"]},
        **buckets, "model_results": collected["proofs"], "limitations": list(dict.fromkeys(limitations)),
    }
    report = redact(report)
    errors = validate(report, "report")
    if errors:
        raise AuditError("report failed validation: " + "; ".join(errors[:5]))
    evidence = [{"schema_version": SCHEMA_VERSION, "origin": f"{output}/evidence.jsonl", "record": record}
                for (output, _), record in sorted(collected["evidence"].items())]
    return report, evidence


def text(value) -> str:
    """Render untrusted strings as inert single-line Markdown."""
    return re.sub(r"([\\`*{}\[\]()_#!|~])", r"\\\1", html.escape(" ".join(str(value).split()), quote=False))


def code(value) -> str:
    return "`" + " ".join(str(value).split()).replace("`", "'").replace("|", "\\|") + "`"


def _place(citation) -> str:
    if citation["path"] is None:
        return code(citation["evidence_id"]) + (" (supplied artifact)" if citation.get("supplied") else "")
    start, end = citation["start_line"], citation["end_line"]
    lines = (f":{start}" if start == end else f":{start}-{end}") if start else ""
    return code(f"{citation['path']}{lines}") + (f" at {code(citation['pointer'])}" if citation["pointer"] else "")


def _entry(row) -> list[str]:
    rating = row["severity"] or (f"{row['triage_priority']} triage priority" if row["triage_priority"] else "unrated severity")
    lines = [f"### {row['id']} {text(row['title'])}", "",
             f"{rating.capitalize()} · {row['confidence']} confidence · {', '.join(row['domains'])} · {text(row['category'])}", "", text(row["summary"])]
    for label, key in (("Severity", "severity_rationale"), ("Confidence", "confidence_rationale"), ("Remediation", "remediation"),
                       ("Regression test", "regression_test")):
        if row[key]:
            lines += ["", f"{label}: {text(row[key])}"]
    if row["verdict"] == "supported" and not row["regression_test"]:
        lines += ["", "Regression test: none recommended by the reviewer."]
    if row["reviewer"]:
        lines += ["", f"Reviewed by {text(row['reviewer'])}: {text(row['review_rationale'] or 'no rationale recorded')}"]
    citations = [c for s in (*row["sources"], *row["decisions"]) for c in s["citations"]]
    declared = {c["evidence_id"] for c in citations if c["problem"] == PREPARED}
    cited = {_place(c): c["problem"] for c in sorted(citations, key=lambda c: bool(c["problem"])) if c["problem"] != PREPARED}
    if declared:
        cited[f"{len(declared)} record(s) listed in report.json"] = PREPARED
    if cited:
        lines += ["", "Evidence:", "", *[f"- {place}" + (f" (not verified: {text(problem)})" if problem else "") for place, problem in cited.items()]]
    lines += ["", "Original records:", "", *[f"- {code(s['ref'])} in {code(s['record'])}, recorded as {text(s['native_verdict'])}" for s in row["sources"]]]
    lines += [f"- Decision by {text(d['reviewer'])}: {text(d['verdict'])}. {text(d['rationale'])}" for d in row["decisions"]]
    extra = [*row["notes"], *row["limitations"], *(f"Merged: {r}." for r in row["merge_reasons"])]
    if row["related"]:
        extra.append(f"Cites overlapping lines with {', '.join(row['related'])}.")
    return lines + (["", "Notes:", "", *[f"- {text(x)}" for x in extra]] if extra else []) + [""]


def _table(head, rows) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head), *["| " + " | ".join(r) + " |" for r in rows], ""]


def markdown(report: dict) -> str:
    revision, scope, coverage = report["revision"], report["scope"], report["coverage"]
    out = [f"# Security audit of {text(scope['project'])}", "", f"Status: {report['status']}. {report['statement']}", "", report["disclaimer"], "",
           "## Scope", "", f"- Authorization: {text(report['authorization'])}",
           f"- Revision: {code(revision['commit']) if revision['commit'] else 'no Git commit found'}, content digest {code(revision['tree_sha256'])}",
           "- Uncommitted changes are not distinguished from the commit. The content digest covers the bytes that were read.",
           f"- Targets: {', '.join(code(t) for t in scope['targets'])}",
           f"- Excluded: {', '.join(code(t) for t in scope['excluded']) or 'none'}",
           f"- Files read: {coverage['files_in_scope']}. Paths not read: {coverage['paths_not_read']}", "",
           "## Selected capabilities", ""]
    out += _table(("Domain", "Selected", "Reason"), [(d["domain"], "yes" if d["selected"] else "no", text(d["reason"])) for d in report["domains"]])
    out += ["## Audit coverage", ""]
    out += _table(("Check", "Status", "Reviewer", "Note"), [
        (code(c["check_id"]), c["status"], text(c["reviewer"] or "–"), text(_detail(c) or "–"))
        for c in coverage["checks"]])
    for title, key, empty in (("Supported findings", "findings", "None recorded."), ("Conflicting reviews", "conflicts", None)):
        if report[key] or empty:
            out += [f"## {title}", ""] + ([line for row in report[key] for line in _entry(row)] or [empty, ""])
    open_items = [row for row in report["hypotheses"] if row["severity"] or row["decisions"] or "flint" in row["sources"][0]["ref"]]
    leads = [row for row in report["hypotheses"] if row not in open_items]
    out += ["## Unverified hypotheses", ""]
    out += [line for row in open_items for line in _entry(row)] or ([] if leads else ["None recorded.", ""])
    if leads:
        out += ["Specialist CLIs produced these leads from declarations and models. Nobody has confirmed them against runtime behavior.", ""]
        out += _table(("ID", "Priority", "Recorded as", "Lead", "Record"), [
            (row["id"], row["triage_priority"] or "–", text(row["sources"][0]["native_verdict"]), text(row["title"]), code(row["sources"][0]["ref"])) for row in leads])
    out += ["## Rejected claims", ""] + ([line for row in report["rejected"] for line in _entry(row)] or ["None recorded.", ""])
    if report["model_results"]:
        out += ["## Model results", "", "These properties hold for the supplied models. They say nothing about code that a model does not represent.", ""]
        out += _table(("Property", "Result", "Engine", "Record"), [(code(p["property_id"]), p["status"], p["engine"], code(p["record"])) for p in report["model_results"]])
    out += ["## Unresolved limitations", "", *[f"- {text(x)}" for x in report["limitations"]]] if report["limitations"] else ["## Unresolved limitations", "", "None recorded."]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).rstrip() + "\n"


def write(run: Path, plan: dict, recon: dict) -> dict:
    report, evidence = build(run, plan, recon)
    write_json(run / "report.json", report)
    write_text(run / "evidence.jsonl", "".join(json.dumps(row, sort_keys=True) + "\n" for row in evidence))
    write_text(run / "report.md", markdown(report))
    return report
