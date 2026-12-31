"""Versioned evidence and claim sidecars for the legacy finding format."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .localio import read_bytes, write_json, write_text
from .redact import redact_obj
from .schema import load_findings, resolve_in_root

VERDICTS = {"candidate": "observed", "unresolved": "unknown", "supported": "supported",
            "reproduced": "reproduced", "rejected": "rejected"}


def export(run_dir: Path, root: Path, run_id: str) -> None:
    claims, records = [], []
    hashes = {}
    for _, finding, problem in load_findings(run_dir):
        if problem or finding is None:
            raise ValueError("finding changed after validation")
        finding_id = finding["id"]
        evidence_ids = []
        for index, item in enumerate(finding["evidence"], start=1):
            evidence_id = f"{finding_id}-E{index:03}"
            evidence_ids.append(evidence_id)
            location = item.get("location")
            digest = None
            if location:
                name = location["file"]
                if name not in hashes:
                    path = resolve_in_root(root, name)
                    if path is None:
                        raise ValueError("citation escaped its source root")
                    hashes[name] = hashlib.sha256(read_bytes(path)).hexdigest()
                digest = hashes[name]
            records.append({
                "schema_version": "1.0",
                "evidence_id": evidence_id,
                "kind": item["kind"],
                "source_locator": location["file"] if location else item.get("tool_run"),
                "location": location,
                "sha256": digest,
                "observation": item["description"],
                "limitations": [] if digest else ["No local source bytes associated with this item."],
            })
        claims.append({
            "claim_id": finding_id,
            "claim_type": finding["category"],
            "evidence_ids": evidence_ids,
            "verdict": VERDICTS[finding["status"]],
            "confidence": finding["confidence"],
            "reviewer_record": finding["verification"],
        })
    records = redact_obj(records, root)
    claims = redact_obj(claims, root)
    write_text(run_dir / "evidence.jsonl", "".join(json.dumps(row, sort_keys=True) + "\n" for row in records),
               replace=True)
    write_json(run_dir / "claims.json", {"schema_version": "1.0", "run_id": run_id, "claims": claims}, replace=True)
