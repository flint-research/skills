"""Validate human-reviewed findings and supplied protective-test records."""

from __future__ import annotations

import re

from .records import array, clean_text, label, object_value, project_path

CLAIM_ID = re.compile(r"MOVE-[0-9]{3,8}")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
VERDICTS = {"observed", "supported", "rejected", "unknown"}


def _entries(file, name):
    doc = file.json()
    if doc.get("schema_version") != "1.0":
        raise ValueError(f"{name} input requires schema_version 1.0")
    return array(doc.get(name), name, 256)


def _cite(citation, sources, book):
    item = object_value(citation, "finding citation")
    path = project_path(item.get("path")).as_posix()
    file = sources.get(path)
    if file is None:
        raise ValueError("finding citation must be within the selected Move source scope")
    if item.get("sha256") != file.sha256:
        raise ValueError("finding citation digest does not match the scoped source")
    start, end = item.get("start_line"), item.get("end_line")
    lines = file.text.splitlines()
    if type(start) is not int or type(end) is not int or not 1 <= start <= end <= len(lines) or end - start >= 100:
        raise ValueError("finding source span is invalid or longer than 100 lines")
    quote = item.get("quote")
    if (not isinstance(quote, str) or not quote.strip() or len(quote) > 4000
            or quote not in "\n".join(lines[start - 1:end])):
        raise ValueError("finding quote does not match the cited source span")
    return book.span(file, start, end, "Source excerpt verified against submitted citation")


def read_findings(file, source_inputs, book):
    findings = []
    seen = set()
    for item in _entries(file, "findings"):
        row = object_value(item, "finding")
        claim_id = row.get("claim_id")
        if not isinstance(claim_id, str) or not CLAIM_ID.fullmatch(claim_id) or claim_id in seen:
            raise ValueError("invalid or duplicate finding ID")
        seen.add(claim_id)
        severity, verdict = row.get("severity"), row.get("verdict")
        if severity not in SEVERITIES or not isinstance(verdict, str) or verdict not in VERDICTS:
            raise ValueError("incorrect finding severity or verdict")
        author = label(row.get("discovered_by"), "discovery reviewer")
        reviewer = None
        if row.get("reviewer_record") is not None:
            rec = object_value(row["reviewer_record"], "reviewer record")
            reviewer = {"reviewer": label(rec.get("reviewer"), "independent reviewer"),
                        "rationale": clean_text(rec.get("rationale"), "review rationale")}
        citations = [
            _cite(citation, source_inputs, book)
            for citation in array(row.get("citations", []), "finding citations", 32)
        ]
        references = array(row.get("evidence_ids", []), "finding evidence IDs", 32)
        if any(not isinstance(ref, str) or ref not in book.rows for ref in references):
            raise ValueError("finding refers to missing evidence")
        remediation = row.get("remediation")
        if remediation is not None:
            remediation = clean_text(remediation, "remediation")
        if verdict == "supported" and (not citations or not remediation or not reviewer
                                       or reviewer["reviewer"].casefold() == author.casefold()):
            raise ValueError("supported findings need matched source citations, remediation, and an independent reviewer")
        if verdict == "rejected" and not reviewer:
            raise ValueError("rejected findings need a reviewer rationale")
        findings.append({
            "claim_id": claim_id, "claim_type": label(row.get("claim_type"), "claim type"),
            "title": clean_text(row.get("title"), "finding title", 160),
            "summary": clean_text(row.get("summary"), "finding summary"),
            "severity": severity, "verdict": verdict,
            "confidence_rationale": clean_text(row.get("confidence_rationale"), "confidence rationale"),
            "discovered_by": author, "reviewer_record": reviewer, "remediation": remediation,
            "evidence_ids": sorted(set(citations + references)),
        })
    return sorted(findings, key=lambda row: (SEVERITIES.index(row["severity"]), row["claim_id"]))


def read_tests(file, book):
    records = []
    seen = set()
    for index, item in enumerate(_entries(file, "test_runs")):
        row = object_value(item, "test run")
        run_id = label(row.get("test_run_id"), "test run ID")
        outcome = row.get("outcome")
        if run_id in seen or outcome not in ("pass", "fail", "inconclusive"):
            raise ValueError("invalid or duplicate protective test record")
        seen.add(run_id)
        ev = book.add(file, "artifact", {"file": file.path, "json_pointer": f"/test_runs/{index}"},
                      "User-supplied protective regression result",
                      ["Attested result. Execution, isolation and test semantics are unverified."])
        records.append({"test_run_id": run_id, "tool": label(row.get("tool"), "test tool"),
                        "tool_version": label(row.get("tool_version"), "test tool version"),
                        "outcome": outcome, "property": clean_text(row.get("property"), "protective property"),
                        "evidence_ids": [ev]})
    return sorted(records, key=lambda row: row["test_run_id"])
