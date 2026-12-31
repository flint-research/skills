"""Render bounded review artifacts in a new directory."""

from __future__ import annotations

import json
import tempfile
import uuid
from pathlib import Path

from . import PLUGIN, SCHEMA_VERSION, VERSION
from .records import canonical, checked_path, now

LIMITS = [
    "Scope and controls are taken from supplied declarations. Live behavior is unverified.",
    "Missing declarations remain unknown until reviewed.",
    "The report provides engineering observations and proposed checks. Legal conclusions require separate assessment.",
]
CLAIM_FIELDS = ("claim_id", "claim_type", "evidence_ids", "verdict", "confidence_rationale", "reviewer_record")


def render(documents, risks):
    inventory = documents["data-inventory.json"]
    flow = documents["processing-flows.json"]
    retention = documents["retention-matrix.json"]["rows"]
    lines = [
        "# Privacy engineering review", "", "## Coverage", "",
        f"- Datasets mapped: {len(inventory['datasets'])}",
        f"- Processing flows mapped: {len(flow['flows'])}",
        f"- Access declarations reviewed: {len(flow['access'])}",
        f"- Retention locations assessed: {len(retention)}",
        f"- Sample batches assessed by aggregate structure: {len(inventory['sample_summaries'])}",
        f"- Review items: {len(risks)}", "", "## Risk register", "",
    ]
    if not risks:
        lines.append("The review identified no gaps under the documented checks and supplied scope.")
    for row in risks:
        lines.extend(["", f"### {row['claim_id']} {row['claim_type'].replace('-', ' ')}", "",
                      f"{row['priority'].capitalize()} priority · {row['verdict']}", "",
                      f"Dataset `{row['dataset_id']}` · Scope `{', '.join(row['scope_ids'])}`", "",
                      row["control"], "", f"Proposed synthetic check. {row['synthetic_check']}", "",
                      *[f"- Evidence `{ref}`" for ref in row["evidence_ids"]]])
    lines.extend(["", "## Coverage gaps", "", *[f"- {item}" for item in LIMITS], ""])
    return "\n".join(lines)


def write(parent: Path, documents, evidence, inventory_sha256, samples_present, started, epoch):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    run_id = f"{started[:10]}-{uuid.uuid4().hex}"
    inputs = [{"source_locator": "input:inventory", "sha256": inventory_sha256}]
    if samples_present:
        inputs.append({"source_locator": "input:samples", "sha256": None})
    risks = documents["controls-checklist.json"]["controls"]
    report = render(documents, risks)
    claims = [{key: risk[key] for key in CLAIM_FIELDS} for risk in risks]
    documents.update({
        "run.json": {"schema_version": SCHEMA_VERSION, "run_id": run_id, "plugin_id": PLUGIN,
                     "plugin_version": VERSION, "inputs": inputs, "started_at": started, "finished_at": now(epoch),
                     "status": "completed-with-gaps" if risks else "completed",
                     "coverage_gaps": LIMITS},
        "claims.json": {"schema_version": SCHEMA_VERSION, "run_id": run_id, "claims": claims},
    })
    destination = parent / run_id
    with tempfile.TemporaryDirectory(dir=parent, prefix=".privacy-review-") as temporary:
        stage = Path(temporary) / "run"
        stage.mkdir()
        for name, record in documents.items():
            (stage / name).write_text(json.dumps(record, indent=2, sort_keys=True, ensure_ascii=True,
                                                 allow_nan=False) + "\n", encoding="utf-8", newline="\n")
        with (stage / "evidence.jsonl").open("wb") as stream:
            for key in sorted(evidence.records):
                stream.write(canonical(evidence.records[key]) + b"\n")
        for name in ("report.md", "privacy-risk-register.md"):
            (stage / name).write_text(report, encoding="utf-8", newline="\n")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("run directory already exists")
        stage.rename(destination)
    return destination
