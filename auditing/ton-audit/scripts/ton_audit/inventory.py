"""Inventory and compare scoped TON declarations."""

from __future__ import annotations

from collections import Counter

from . import SCHEMA_VERSION, abi
from .records import Inputs, canonical, digest, label, project_path
from .source import Scanner

SECTIONS = ("handlers", "actions", "layouts", "getters")
STANDARD_GAPS = [
    "Source review is lexical. Generated code, imports, aliases and actual dispatch require manual confirmation.",
    "No TVM execution, effective authorization, deployment state or cross-contract delivery is inferred.",
]


def snapshot(root, scopes, abi_path, book, compiler=None):
    inputs = Inputs(root)
    scopes = [project_path(p).as_posix() for p in scopes]
    files, gaps = inputs.source_files(scopes)
    if not files and not abi_path:
        raise ValueError("select TON source with --source or a supported ABI with --abi")
    source = {section: [] for section in SECTIONS}
    for file in files:
        results = Scanner(file, book).collect()
        for section, rows in results.items():
            source[section].extend(rows)
    artifact = abi.normalize(inputs.read(abi_path), book) if abi_path else None
    if not files:
        gaps.append("No TON source supplied. Runtime checks and sender authorization are unreviewed.")
    elif not source["handlers"]:
        gaps.append("No entry-point declarations recognized. Confirm the selected contract and dispatch manually.")
    if artifact is None:
        gaps.append("No supported ABI supplied. Layout and interface claims are source-only.")
    if any(call["kind"] == "send" and call["literal_mode"] is None for call in source["actions"]):
        gaps.append("Some send modes are symbolic or unresolved. Review their values and branch conditions.")
    if any(file.path.lower().endswith((".fc", ".func")) for file in files):
        gaps.append("FunC storage serializers and message decoders require manual layout review.")
    runtime = label(compiler, "compiler version") if compiler else None
    if runtime is None and not (artifact and artifact["compiler_version"]):
        gaps.append("No compiler version supplied.")
    result = {
        "schema_version": SCHEMA_VERSION, "analysis_kind": "lexical-and-supplied-abi",
        "compiler_version": runtime, "source_scope": scopes, "source_files": [f.path for f in files],
        "abi": artifact, "coverage_gaps": sorted(set(gaps + STANDARD_GAPS)),
    }
    flow = {"schema_version": SCHEMA_VERSION, "handlers": source["handlers"],
            "actions": source["actions"], "getters": source["getters"],
            "declaration_differences": _disagreements(source, artifact)}
    state = {"schema_version": SCHEMA_VERSION, "declarations": source["layouts"],
             "storage_markers": [action for action in source["actions"]
                                 if action["kind"] in ("state-read", "state-write", "commit", "code-change")]}
    return inputs, result, flow, state


def _disagreements(source, artifact):
    if artifact is None or artifact["format"] != "ton-core":
        return []
    source_messages = {}
    for layout in source["layouts"]:
        if layout["language"] == "tact" and layout["role"] == "message":
            source_messages.setdefault(layout["name"], []).append(layout)
    rows = []
    for declaration in artifact["entries"]:
        if declaration["category"] != "type":
            continue
        matching = source_messages.get(declaration["name"], [])
        if len(matching) != 1:
            continue
        before = matching[0]
        if before["declared_tag"] is not None and declaration["tag"] is not None and before["declared_tag"] != declaration["tag"]:
            rows.append({"name": declaration["name"], "field": "message-tag", "source": before["declared_tag"],
                         "abi": declaration["tag"], "evidence_ids": before["evidence_ids"] + declaration["evidence_ids"]})
    return rows


def _strip(record):
    if isinstance(record, dict):
        return {k: _strip(value) for k, value in record.items() if k != "evidence_ids"}
    if isinstance(record, list):
        return [_strip(item) for item in record]
    return record


def _source_sections(flow, state):
    return {"handlers": flow["handlers"], "actions": flow["actions"], "getters": flow["getters"],
            "layouts": state["declarations"]}


def compare(before, after, book):
    old, old_flow, old_state = before
    new, new_flow, new_state = after
    changes = []
    notes = [
        "Comparison covers supplied declarations only. Review receiver selection, encoding, state migration and callers manually.",
        "A matching interface does not establish on-chain behavior or equivalence.",
    ]

    def record(section, name, left, right, refs):
        changes.append({"section": section, "name": name, "before": left, "after": right,
                        "evidence_ids": sorted(set(refs))})

    left, right = old["abi"], new["abi"]
    if left and right and left["format"] == right["format"]:
        if left["contract"] != right["contract"]:
            record("abi", "contract", left["contract"], right["contract"], left["evidence_ids"] + right["evidence_ids"])
        first, second = [
            {(row["category"], row["name"]): row for row in entry["entries"]} for entry in (left, right)
        ]
        for key in sorted(first.keys() | second.keys()):
            a, b = first.get(key), second.get(key)
            if _strip(a) != _strip(b):
                record("abi-" + key[0], key[1], _strip(a), _strip(b),
                       (a or left)["evidence_ids"] + (b or right)["evidence_ids"])
    else:
        notes.append("ABI comparison requires two supplied artifacts in the same format.")
    source_compared = bool(old["source_files"] and new["source_files"])
    if source_compared:
        for section in SECTIONS:
            a = _source_sections(old_flow, old_state)[section]
            b = _source_sections(new_flow, new_state)[section]
            prior = Counter(digest(canonical(_strip(row))) for row in a)
            current = Counter(digest(canonical(_strip(row))) for row in b)
            if prior == current:
                if section in ("handlers", "actions") and _strip(a) != _strip(b):
                    record("source-order", section, _strip(a), _strip(b),
                           [ref for row in a + b for ref in row["evidence_ids"]])
                continue
            old_rows = [row for row in a if prior[digest(canonical(_strip(row)))] != current[digest(canonical(_strip(row)))]]
            new_rows = [row for row in b if prior[digest(canonical(_strip(row)))] != current[digest(canonical(_strip(row)))]]
            record("source", section, _strip(old_rows), _strip(new_rows),
                   [ref for row in old_rows + new_rows for ref in row["evidence_ids"]])
    else:
        notes.append("Source comparison requires sources for both versions.")
    if not source_compared and not (left and right and left["format"] == right["format"]):
        raise ValueError("no comparable inputs. Supply source on both sides or two ABIs in the same format")
    refs = sorted({ref for row in changes for ref in row["evidence_ids"]})
    return {"schema_version": SCHEMA_VERSION,
            "status": "differences-observed" if changes else "same-reported-surface",
            "changes": changes, "evidence": [book.rows[ref] for ref in refs], "limitations": notes}
