"""Write one complete offline Move audit run."""

from __future__ import annotations

import html
import json
import os
import re
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

from . import PLUGIN_ID, SCHEMA_VERSION, VERSION
from .records import checked_path, json_text

CLAIM_FIELDS = ("claim_id", "claim_type", "evidence_ids", "verdict", "confidence_rationale", "reviewer_record")


def clock():
    override = os.environ.get("SOURCE_DATE_EPOCH")
    value = datetime.fromtimestamp(int(override), UTC) if override is not None else datetime.now(UTC)
    return value.isoformat(timespec="seconds")


def _escape(value):
    safe = html.escape(" ".join(value.split()))
    return re.sub(r"([\\`*{}\[\]()_#!|~])", r"\\\1", safe)


def _report(inventory, authority, layouts, findings, tests):
    rows = ["# Move audit report", "", "## Coverage", "",
            f"- Move dialect: {inventory['dialect']}",
            f"- Source modules in scope: {len(inventory['modules'])}",
            f"- Compiled interface exports: {len(inventory['abi_modules'])}",
            f"- Source and ABI declaration differences: {len(authority['declaration_differences'])}",
            f"- Lexical authority or storage markers: {len(authority['markers'])}",
            f"- Source layouts: {len(layouts['layouts'])}",
            f"- Supplied protective test records: {len(tests)}", "",
            "## Findings", "",
            f"Supported findings in supplied records: {sum(f['verdict'] == 'supported' for f in findings)}."]
    if not findings:
        rows.append("No reviewed finding records were supplied.")
    for finding in findings:
        rows.extend(["", f"### {finding['claim_id']} {_escape(finding['title'])}", "",
                     f"{finding['severity'].capitalize()} · {finding['verdict']}", "",
                     _escape(finding["summary"]), "", f"Confidence: {_escape(finding['confidence_rationale'])}"])
        if finding["remediation"]:
            rows.extend(["", f"Remediation: {_escape(finding['remediation'])}"])
        if finding["reviewer_record"]:
            reviewer = finding["reviewer_record"]
            rows.extend(["", f"Review by {_escape(reviewer['reviewer'])}. {_escape(reviewer['rationale'])}"])
        if finding["evidence_ids"]:
            rows.extend(["", "Evidence", "", *[f"- `{ref}`" for ref in finding["evidence_ids"]]])
    rows.extend(["", "## Coverage gaps", "", *[f"- {_escape(gap)}" for gap in inventory["coverage_gaps"]], ""])
    return "\n".join(rows)


def write_run(parent, inventory, authority, layouts, findings, tests, inputs, book, started_at):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    run_id = f"{started_at[:10]}-{uuid.uuid4().hex}"
    run = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id, "plugin_id": PLUGIN_ID, "plugin_version": VERSION,
        "inputs": [{"path": f.path, "sha256": f.sha256, "size_bytes": f.size_bytes}
                   for f in sorted(inputs.files.values(), key=lambda f: f.path)],
        "started_at": started_at, "finished_at": clock(), "tool_versions": {},
        "status": "completed-with-gaps", "coverage_gaps": inventory["coverage_gaps"],
    }
    claims = [{key: entry[key] for key in CLAIM_FIELDS} for entry in findings]
    documents = {
        "run.json": run, "module-inventory.json": inventory, "authority-map.json": authority, "layout-model.json": layouts,
        "findings.json": {"schema_version": SCHEMA_VERSION, "findings": findings},
        "test-runs.json": {"schema_version": SCHEMA_VERSION, "test_runs": tests},
        "claims.json": {"schema_version": SCHEMA_VERSION, "run_id": run_id, "claims": claims},
    }
    destination = parent / run_id
    with tempfile.TemporaryDirectory(dir=parent, prefix=".move-audit-") as interim:
        staging = Path(interim) / "run"
        staging.mkdir()
        for name, value in documents.items():
            (staging / name).write_text(json_text(value), encoding="utf-8", newline="\n")
        with (staging / "evidence.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for row in sorted(book.rows.values(), key=lambda item: item["evidence_id"]):
                stream.write(json.dumps(row, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n")
        (staging / "report.md").write_text(_report(inventory, authority, layouts, findings, tests),
                                            encoding="utf-8", newline="\n")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("run directory already exists")
        staging.rename(destination)
    return destination
