"""Write a complete run in an isolated directory and render the report."""

import json
import os
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from .records import checked_path
from .review import control_label

SEVERITIES = ("high", "medium", "info")


def report(run, current, changes):
    inventory = Counter(row["resource_type"] for row in current["resources"])
    edges = Counter(row["effect"] for row in current["edges"])
    shadowed = sum(row["shadowed_by_explicit_deny"] is True for row in current["edges"])
    lines = [
        "# Cloud Security review", "", f"Input format: `{run['format']}`.",
        f"Reviewed {len(current['resources'])} resource declarations and {len(current['edges'])} IAM records.",
        "Effective controls depend on deployment state and policy layers outside these artifacts.",
    ]
    if inventory:
        lines += ["", "## Resource inventory", ""]
        lines += [f"- `{kind}` × {count}" for kind, count in sorted(inventory.items())]
    if edges:
        lines += ["", "## IAM declarations", ""]
        lines += [f"- {effect.capitalize()} × {count}" for effect, count in sorted(edges.items())]
        lines += [f"- Allow statements covered by an unconditional deny in the supplied document × {shadowed}"]
    lines += ["", "## Posture findings", ""]
    rows = sorted(current["findings"], key=lambda f: (SEVERITIES.index(f["severity"]), f["rule"], f["finding_id"]))
    if not rows:
        lines.append("The supported checks produced zero findings. Review the coverage below.")
    for row in rows:
        lines.append(f"- **{row['severity'].capitalize()} · {row['rule']}** {row['summary']} "
                     f"{row['follow_up']} Evidence `{row['evidence_ids'][0]}`.")
    if changes is not None:
        lines += ["", "## Configuration diff", ""]
        counts = Counter(row["status"] for row in changes)
        lines += [f"Added {counts['added']}, removed {counts['removed']}, changed {counts['changed']}."]
        for row in changes:
            evidence = ", ".join(f"`{ref}`" for ref in row["evidence_ids"])
            state = row["after"] or row["before"]
            lines.append(f"- {row['status'].capitalize()} `{state['resource_type']}` `{row['resource_id']}`. "
                         f"Evidence {evidence}.")
            if row["status"] == "changed":
                left, right = row["before"], row["after"]
                names = sorted(left["controls"].keys() | right["controls"].keys())
                for key in names:
                    old, new = left["controls"].get(key), right["controls"].get(key)
                    if old != new:
                        lines.append(f"  - {control_label(key)} changed from `{json.dumps(old)}` "
                                     f"to `{json.dumps(new)}`.")
                if left["iam_statement_ids"] != right["iam_statement_ids"]:
                    lines.append("  - IAM statement or binding projections changed.")
            for key, label in (("added_finding_rules", "Added"), ("removed_finding_rules", "Removed")):
                if row[key]:
                    lines.append(f"  - {label} finding rules: {', '.join(row[key])}.")
    lines += ["", "## Coverage", ""]
    for gap in run["coverage_gaps"]:
        lines.append(f"- {gap}")
    return "\n".join(lines) + "\n"


def write_bundle(parent, run_id, files, evidence, markdown):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    staged = Path(tempfile.mkdtemp(prefix=".cloud-", dir=parent))
    final = parent / run_id
    try:
        if os.path.lexists(final):
            raise ValueError("run directory already exists")
        for name, value in files.items():
            (staged / name).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with (staged / "evidence.jsonl").open("w", encoding="utf-8") as stream:
            for key in sorted(evidence.records):
                stream.write(json.dumps(evidence.records[key], sort_keys=True) + "\n")
        (staged / "report.md").write_text(markdown, encoding="utf-8")
        staged.rename(final)
    finally:
        if staged.exists():
            shutil.rmtree(staged)
    return final
