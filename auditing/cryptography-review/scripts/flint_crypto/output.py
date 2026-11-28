"""Render a complete review into a new run directory."""

from __future__ import annotations

import json
import platform
import tempfile
import uuid
from pathlib import Path

from . import PLUGIN, SCHEMA_VERSION, VERSION
from .records import canonical, checked_path, now

GAPS = [
    "The review compares declared configuration metadata. Application execution and effective deployment are unverified.",
    "Built-in vectors run only in the CLI runtime. Supplied test results are recorded as attestations.",
    "A consistent check applies only to the selected profile and the supplied fields.",
]


def render(documents):
    checks = documents["spec-mapping.json"]["checks"]
    results = documents["vector-results.json"]["results"]
    issues = [row for row in checks if row["result"] != "consistent"]
    lines = [
        "# Cryptography review", "", "## Coverage", "",
        f"- Cryptographic operations mapped: {len(documents['crypto-inventory.json']['operations'])}",
        f"- Logical keys mapped: {len(documents['crypto-inventory.json']['keys'])}",
        f"- Policy checks: {len(checks)}",
        f"- Review items: {len(issues)}", "",
        "## Review items", "",
    ]
    if not issues:
        lines.append("The declared configuration is consistent with the checks applied to this scope.")
    for row in issues:
        lines.extend(["", f"### {row['id']} {row['rule'].replace('-', ' ')}", "",
                      f"{row['priority'].capitalize()} priority · {row['result']} · {', '.join(row['subjects'])}", "",
                      row["description"], "", row["remediation"], "",
                      *[f"- Evidence `{ref}`" for ref in row["evidence_ids"]], "",
                      f"[Reference]({row['reference']})"])
    lines += ["", "## Public vectors and supplied outcomes", ""]
    for row in results:
        lines.append(f"- `{row['id']}` · {row['case']} · {row['outcome']} · {row['execution']}")
    lines += ["", "## Coverage gaps", "", *[f"- {gap}" for gap in GAPS], ""]
    return "\n".join(lines), issues


def write(parent: Path, documents, book, inventory_digest, started, epoch):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    run_id = f"{started[:10]}-{uuid.uuid4().hex}"
    report, issues = render(documents)
    failed = any(row["execution"] == "cli-runtime" and row["outcome"] == "fail"
                 for row in documents["vector-results.json"]["results"])
    status = "self-check-failed" if failed else "completed-with-gaps" if issues else "completed"
    documents["run.json"] = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id, "plugin_id": PLUGIN, "plugin_version": VERSION,
        "inputs": [{"source_locator": "input:inventory", "sha256": inventory_digest}],
        "started_at": started, "finished_at": now(epoch), "status": status, "coverage_gaps": GAPS,
        "tool_versions": {"python": platform.python_version()},
    }
    documents["claims.json"] = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id,
        "claims": [{"claim_id": r["id"], "claim_type": r["rule"], "verdict": r["result"],
                    "evidence_ids": r["evidence_ids"], "reviewer_record": None,
                    "confidence_rationale": "Compared supplied metadata. Effective application behavior is unverified."}
                   for r in issues],
    }
    destination = parent / run_id
    with tempfile.TemporaryDirectory(dir=parent, prefix=".crypto-review-") as temporary:
        stage = Path(temporary) / "run"
        stage.mkdir()
        for name, value in documents.items():
            (stage / name).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n",
                                     encoding="utf-8", newline="\n")
        with (stage / "evidence.jsonl").open("wb") as stream:
            for key in sorted(book.records):
                stream.write(canonical(book.records[key]) + b"\n")
        for name in ("review.md", "report.md"):
            (stage / name).write_text(report, encoding="utf-8", newline="\n")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("run directory already exists")
        stage.rename(destination)
    return destination, len(issues), failed
