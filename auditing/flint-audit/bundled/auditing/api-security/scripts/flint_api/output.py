"""Render API security review artifacts without including source or example values."""

from __future__ import annotations

import json
import tempfile
import uuid
from pathlib import Path

from . import PLUGIN, SCHEMA_VERSION, VERSION
from .records import canonical, checked_path, now

LIMITS = [
    "Contract, policy and lexical source evidence describe supplied inputs. Effective deployment controls are unverified.",
    "Regression checks are proposed for local synthetic fixtures. The review performs no API calls.",
]


def render(documents, gaps):
    endpoints = documents["endpoints.json"]["endpoints"]
    findings = documents["findings.json"]["findings"]
    names = {e["endpoint_id"]: f"{e['method']} {e['route']}" for e in endpoints}
    report = ["# API security review", "", "## Coverage", "", f"- Operations inventoried: {len(endpoints)}",
              f"- Review items: {len(findings)}", "", "## Review items", ""]
    plan = ["# API regression plan", "", "Proposed expectations for authorized local mocks and synthetic identities.", ""]
    for row in findings:
        heading = f"### {row['claim_id']} {row['claim_type'].replace('-', ' ').replace('_', ' ')}"
        operation = names[row["endpoint_id"]]
        report.extend([heading, "", f"`{operation}` · {row['priority']} priority · {row['verdict']}", "",
                       row["remediation"], "", *[f"- Evidence `{ref}`" for ref in row["evidence_ids"]], "",
                       f"[Reference]({row['reference']})", ""])
        plan.extend([f"- `{operation}` · {row['claim_id']}. {row['regression_check']}"])
    if not findings:
        report.append("The review found no gaps under the checks applied to the supplied scope.")
        plan.append("No regression items were generated for the supplied scope.")
    report += ["", "## Coverage gaps", "", *[f"- {gap}" for gap in gaps], ""]
    return "\n".join(report), "\n".join([*plan, ""])


def write(parent: Path, documents, book, started, epoch, inputs, gaps):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    run_id = f"{started[:10]}-{uuid.uuid4().hex}"
    gaps = sorted(set([*LIMITS, *gaps]))
    report, plan = render(documents, gaps)
    findings = documents["findings.json"]["findings"]
    documents["run.json"] = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id, "plugin_id": PLUGIN, "plugin_version": VERSION,
        "inputs": inputs, "started_at": started, "finished_at": now(epoch), "status": "completed-with-gaps",
        "coverage_gaps": gaps,
    }
    fields = ("claim_id", "claim_type", "verdict", "evidence_ids", "reviewer_record", "confidence_rationale")
    documents["claims.json"] = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id,
        "claims": [{key: row[key] for key in fields} for row in findings],
    }
    destination = parent / run_id
    with tempfile.TemporaryDirectory(dir=parent, prefix=".api-security-") as tmp:
        stage = Path(tmp) / "run"
        stage.mkdir()
        for name, document in documents.items():
            (stage / name).write_text(json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n",
                                      encoding="utf-8", newline="\n")
        with (stage / "evidence.jsonl").open("wb") as stream:
            for key in sorted(book.records):
                stream.write(canonical(book.records[key]) + b"\n")
        (stage / "report.md").write_text(report, encoding="utf-8", newline="\n")
        (stage / "regression-plan.md").write_text(plan, encoding="utf-8", newline="\n")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("run directory already exists")
        stage.rename(destination)
    return destination
