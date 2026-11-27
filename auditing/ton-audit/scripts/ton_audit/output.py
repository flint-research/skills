"""Write one complete offline TON audit run."""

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


def _report(inventory, flow, state, findings, tests):
    rows = ["# TON audit report", "", "## Coverage", "",
            f"- Source files in scope: {len(inventory['source_files'])}",
            f"- Receiver declarations recognized: {len(flow['handlers'])}",
            f"- Source and ABI declaration differences: {len(flow['declaration_differences'])}",
            f"- Message, reserve, storage and code markers: {len(flow['actions'])}",
            f"- State and message layout declarations: {len(state['declarations'])}",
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


def write_run(parent, inventory, flow, state, findings, tests, inputs, book, started_at):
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
        "run.json": run, "contract-inventory.json": inventory, "message-flow.json": flow, "state-model.json": state,
        "findings.json": {"schema_version": SCHEMA_VERSION, "findings": findings},
        "test-runs.json": {"schema_version": SCHEMA_VERSION, "test_runs": tests},
        "claims.json": {"schema_version": SCHEMA_VERSION, "run_id": run_id, "claims": claims},
    }
    destination = parent / run_id
    with tempfile.TemporaryDirectory(dir=parent, prefix=".ton-audit-") as interim:
        staging = Path(interim) / "run"
        staging.mkdir()
        for name, value in documents.items():
            (staging / name).write_text(json_text(value), encoding="utf-8", newline="\n")
        with (staging / "evidence.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for row in sorted(book.rows.values(), key=lambda item: item["evidence_id"]):
                stream.write(json.dumps(row, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n")
        (staging / "report.md").write_text(_report(inventory, flow, state, findings, tests),
                                            encoding="utf-8", newline="\n")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("run directory already exists")
        staging.rename(destination)
    return destination
