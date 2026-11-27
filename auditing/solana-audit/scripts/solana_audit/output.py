"""Write one completed run and render only validated records."""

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


def text(value):
    safe = html.escape(" ".join(value.split()))
    return re.sub(r"([\\`*{}\[\]()_#!|~])", r"\\\1", safe)


def report(inventory, graph, findings, tests):
    source = inventory["source"]
    ids = inventory["idl"]
    supported = sum(row["verdict"] == "supported" for row in findings)
    sections = ["# Solana audit report", "", "## Coverage", "",
                f"- Anchor source instructions recognized: {len(source['instructions'])}",
                f"- IDL instructions supplied: {len(ids['instructions']) if ids else 'unavailable'}",
                f"- Source/IDL declaration differences: {len(graph['declaration_differences'])}",
                f"- Lexical CPI call sites: {len(source['cpi_sites'])}",
                f"- Supplied protective test records: {len(tests)}",
                "", "## Findings", "", f"Supported findings in supplied records: {supported}."]
    if not findings:
        sections.append("No reviewed finding records were supplied.")
    for row in findings:
        sections.extend(["", f"### {row['claim_id']} {text(row['title'])}", "",
                         f"{row['severity'].capitalize()} · {row['verdict']}", "",
                         text(row["summary"]), "",
                         f"Confidence: {text(row['confidence_rationale'])}"])
        if row["remediation"]:
            sections.extend(["", f"Remediation: {text(row['remediation'])}"])
        if row["reviewer_record"]:
            info = row["reviewer_record"]
            sections.extend(["", f"Review by {text(info['reviewer'])} — {text(info['rationale'])}"])
        if row["evidence_ids"]:
            sections.extend(["", "Evidence", "", *[f"- `{ref}`" for ref in row["evidence_ids"]]])
    sections.extend(["", "## Coverage gaps", "", *[f"- {text(gap)}" for gap in inventory["coverage_gaps"]],
                     "", "Review each declared difference and cite exact source before drawing a security conclusion.", ""])
    return "\n".join(sections)


def wrapped(key, records):
    return {"schema_version": SCHEMA_VERSION, key: records}


def write_run(parent: Path, inventory, graph, findings, tests, inputs, book, started_at):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    run_id = f"{started_at[:10]}-{uuid.uuid4().hex}"
    run = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id, "plugin_id": PLUGIN_ID, "plugin_version": VERSION,
        "inputs": [{"path": f.path, "sha256": f.sha256, "size_bytes": f.size_bytes}
                   for f in sorted(inputs.files.values(), key=lambda f: f.path)],
        "started_at": started_at, "finished_at": clock(), "tool_versions": {},
        "status": "completed-with-gaps" if inventory["coverage_gaps"] else "completed",
        "coverage_gaps": inventory["coverage_gaps"],
    }
    claims = [{"claim_id": f["claim_id"], **{key: f[key] for key in CLAIM_FIELDS if key != "claim_id"}} for f in findings]
    artifacts = {
        "run.json": run, "program-inventory.json": inventory, "account-graph.json": graph,
        "findings.json": wrapped("findings", findings), "test-runs.json": wrapped("test_runs", tests),
        "claims.json": {"run_id": run_id, **wrapped("claims", claims)},
    }
    destination = parent / run_id
    with tempfile.TemporaryDirectory(dir=parent, prefix=".solana-audit-") as workspace:
        staging = Path(workspace) / "run"
        staging.mkdir()
        for name, value in artifacts.items():
            (staging / name).write_text(json_text(value), encoding="utf-8", newline="\n")
        with (staging / "evidence.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for row in sorted(book.rows.values(), key=lambda row: row["evidence_id"]):
                stream.write(json.dumps(row, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n")
        (staging / "report.md").write_text(report(inventory, graph, findings, tests), encoding="utf-8", newline="\n")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("run directory already exists")
        staging.rename(destination)
    return destination
