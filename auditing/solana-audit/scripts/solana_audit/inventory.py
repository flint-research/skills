"""Build program inventory, account graph and IDL comparison from local inputs."""

from __future__ import annotations

from collections import Counter
from itertools import islice
from pathlib import Path

import tomllib

from . import SCHEMA_VERSION, idl, rust
from .records import Evidence, Inputs, array, label, object_value, project_path

KINDS = ("program_ids", "instructions", "contexts", "cpi_sites", "source_markers")
GAPS = [
    "Rust analysis is lexical. Features, procedural macros, type aliases and conditional compilation are not expanded.",
    "Deployment state, runtime and upgrade authorities are unverified without separately supplied evidence.",
]
FLAG_NAMES = ("signer", "writable", "optional")


def _packages(file, rows, section, book):
    result = []
    for index, raw in enumerate(array(rows, section)):
        row = object_value(raw, "package")
        name, version = label(row.get("name"), "package name"), label(row.get("version"), "package version")
        targets = array(row.get("targets", []), "package targets", 64)
        build_script = any("custom-build" in array(object_value(target).get("kind", []), "target kinds")
                           for target in targets)
        locator = {"file": file.path}
        if section == "packages":
            locator["json_pointer"] = f"/packages/{index}"
        ev = book.add(file, "artifact", locator, f"Declared package {name}")
        result.append({"name": name, "version": version, "build_script_declared": build_script if targets else None,
                       "evidence_ids": [ev]})
    return sorted(result, key=lambda row: (row["name"], row["version"]))


def _cargo(inputs, book, metadata, lock):
    if metadata:
        file = inputs.read(metadata)
        doc = file.json()
        if type(doc.get("version")) is not int or doc["version"] != 1:
            raise ValueError("Cargo metadata format version 1 is required")
        return {"kind": "cargo-metadata-v1", "packages": _packages(file, doc.get("packages"), "packages", book)}
    if lock:
        file = inputs.read(lock)
        doc = tomllib.loads(file.text)
        if type(doc.get("version")) is not int or doc["version"] not in (2, 3, 4):
            raise ValueError("supported Cargo.lock formats are 2, 3 and 4")
        return {"kind": "cargo-lock", "packages": _packages(file, doc.get("package", []), "package", book)}
    return None


def _flatten(context, lookup, prefix=(), active=()):
    if context["name"] in active or len(active) >= 16:
        raise ValueError("Anchor context graph is cyclic or too deeply nested")
    for field in context["fields"]:
        path = (*prefix, field["name"])
        nested = field["nested_context"]
        if nested in lookup:
            yield from _flatten(lookup[nested], lookup, path, (*active, context["name"]))
        else:
            yield {"path": ".".join(path), **field}


def _account_map(source, normalized, gaps):
    graph = []
    counts = Counter(ctx["name"] for ctx in source["contexts"])
    lookup = {ctx["name"]: ctx for ctx in source["contexts"] if counts[ctx["name"]] == 1}
    if len(lookup) != len(source["contexts"]):
        gaps.append("Ambiguous source context names were omitted from source-to-IDL comparisons.")
    declarations = Counter(idl.key(ix["name"]) for ix in source["instructions"])
    instructions = {idl.key(row["name"]): row for row in (normalized or {}).get("instructions", [])}
    differences = []
    compared_fields = 0
    for ix in source["instructions"]:
        source_name = idl.key(ix["name"])
        ctx = lookup.get(ix["context"])
        other = instructions.get(source_name)
        if declarations[source_name] != 1:
            gaps.append("Ambiguous instruction names were omitted from source-to-IDL comparisons.")
            continue
        if ctx is None:
            gaps.append(f"Source context for {ix['name']} could not be resolved.")
        fields = list(islice(_flatten(ctx, lookup), 513)) if ctx is not None else []
        compared_fields += len(fields)
        if len(fields) > 512 or compared_fields > 4000:
            raise ValueError("account graph limit reached. Narrow the source scope")
        if ctx is not None and other is not None and all(row["wrapper"] for row in fields):
            source_paths = {idl.key(field["path"]): field for field in fields}
            idl_paths = {idl.key(field["path"]): field for field in other["accounts"]}
            for name, field in source_paths.items():
                peer = idl_paths.get(name)
                if peer is None:
                    differences.append({"instruction": ix["name"], "account": field["path"], "field": "presence",
                                        "source": True, "idl": False, "evidence_ids": field["evidence_ids"] + other["evidence_ids"]})
                    continue
                for flag in FLAG_NAMES:
                    if field[flag] != peer[flag]:
                        differences.append({"instruction": ix["name"], "account": field["path"], "field": flag,
                                            "source": field[flag], "idl": peer[flag],
                                            "evidence_ids": field["evidence_ids"] + peer["evidence_ids"]})
            for name, peer in idl_paths.items():
                if name not in source_paths:
                    differences.append({"instruction": ix["name"], "account": peer["path"], "field": "presence",
                                        "source": False, "idl": True, "evidence_ids": ctx["evidence_ids"] + peer["evidence_ids"]})
            if source_paths.keys() == idl_paths.keys() and list(source_paths) != list(idl_paths):
                differences.append({"instruction": ix["name"], "account": None, "field": "account_order",
                                    "source": list(source_paths), "idl": list(idl_paths),
                                    "evidence_ids": ctx["evidence_ids"] + other["evidence_ids"]})
        elif ctx and other:
            gaps.append(f"Unresolved account types prevent a source-to-IDL comparison for {ix['name']}.")
        graph.append({"instruction": ix["name"], "context": ix["context"], "source_accounts": fields,
                      "idl_accounts": other["accounts"] if other else None, "evidence_ids": ix["evidence_ids"]})
    for match, ix in instructions.items():
        if match not in declarations:
            graph.append({"instruction": ix["name"], "context": None, "source_accounts": None,
                          "idl_accounts": ix["accounts"], "evidence_ids": ix["evidence_ids"]})
    if normalized is not None and source["instructions"] and set(declarations) != set(instructions):
        gaps.append("Source and supplied IDL instruction-name coverage differ.")
    if normalized and normalized["address"] and len(source["program_ids"]) == 1:
        declared = source["program_ids"][0]
        if declared["address"] != normalized["address"]:
            differences.append({"instruction": None, "account": None, "field": "program_id",
                                "source": declared["address"], "idl": normalized["address"],
                                "evidence_ids": declared["evidence_ids"] + normalized["evidence_ids"]})
    return graph, differences


def snapshot(root: Path, sources, idl_path, book: Evidence, runtime=None, metadata=None, lock=None):
    inputs = Inputs(root)
    scope = [project_path(p).as_posix() for p in sources]
    files, gaps = inputs.rust_files(scope)
    if not files and not idl_path:
        raise ValueError("scope contains no Rust source or supplied Anchor IDL")
    source = {kind: [] for kind in KINDS}
    for file in files:
        facts = rust.Source(file, book).collect()
        for kind in KINDS:
            source[kind].extend(facts[kind])
    normalized = idl.normalize(inputs.read(idl_path), book) if idl_path else None
    if not normalized:
        gaps.append("No Anchor IDL supplied. Interface and layout comparison is unavailable.")
    if not source["instructions"]:
        gaps.append("No Anchor instruction handlers recognized. Review native dispatch or unresolved source manually.")
    if not source["program_ids"] and not source["source_markers"] and not source["instructions"] and not normalized:
        gaps.append("No recognizable Solana program markers. Confirm that the selected inputs belong to a Solana program.")
    if len(source["program_ids"]) > 1:
        gaps.append("Multiple declare_id values were found. Narrow scope to one program before relying on joins.")
    accounts, differences = _account_map(source, normalized, gaps)
    program_accounts = {}
    for context in source["contexts"]:
        for field in context["fields"]:
            if field["wrapper"] in ("Program", "Interface") and field["program_type"]:
                program_accounts.setdefault((context["name"], field["name"]), []).append(field)
    for call in source["cpi_sites"]:
        candidates = program_accounts.get((call["handler_context"], call["target_account_hint"]), [])
        call["program_type_hint"] = candidates[0]["program_type"] if len(candidates) == 1 else None
        if len(candidates) == 1:
            call["evidence_ids"] += candidates[0]["evidence_ids"]
    version = label(runtime, "runtime version") if runtime else None
    if version is None:
        gaps.append("No Solana runtime version supplied.")
    dependencies = _cargo(inputs, book, metadata, lock)
    if dependencies is None:
        gaps.append("No Cargo metadata or lockfile supplied.")
    graph = {"schema_version": SCHEMA_VERSION, "instructions": accounts, "declaration_differences": differences,
             "limitations": ["IDL flags describe the declared interface. Source flags are lexical declarations."]}
    return inputs, {
        "schema_version": SCHEMA_VERSION, "analysis_kind": "lexical-and-supplied-artifacts",
        "runtime_version": version, "source_paths": scope, "source_files": [file.path for file in files],
        "source": source, "idl": normalized,
        "dependencies": dependencies, "coverage_gaps": sorted(set(gaps + GAPS)),
    }, graph


def differences(before, after):
    """Compare retained IDL declarations before and after, excluding evidence IDs from equality."""
    old, new = before["idl"], after["idl"]
    if old is None or new is None:
        raise ValueError("diff requires IDLs for both versions")
    rows = []

    def add(section, name, change, prior, current, evidence_ids):
        rows.append({"section": section, "name": name, "change": change, "before": prior, "after": current,
                     "evidence_ids": sorted(set(evidence_ids))})

    if old["address"] != new["address"]:
        add("program", "address", "changed", old["address"], new["address"], old["evidence_ids"] + new["evidence_ids"])

    for section, attrs in (("instructions", ("discriminator", "args_digest", "accounts")),
                           ("types", ("discriminator", "type_digest", "fields"))):
        left, right = [{row["name"]: row for row in value[section]} for value in (old, new)]
        for name in sorted(left.keys() | right.keys()):
            a, b = left.get(name), right.get(name)
            ev = (a or old)["evidence_ids"] + (b or new)["evidence_ids"]
            if a is None or b is None:
                add(section, name, "added" if a is None else "removed", a is not None, b is not None, ev)
                continue
            for attr in attrs:
                old_value, new_value = a[attr], b[attr]
                references = ev
                if attr == "accounts":
                    references = ev + [eid for items in (old_value, new_value) for row in items for eid in row["evidence_ids"]]
                    old_value, new_value = [[{k: v for k, v in row.items() if k != "evidence_ids"} for row in items]
                                            for items in (old_value, new_value)]
                if old_value != new_value:
                    add(section, name, attr, old_value, new_value, references)

    for kind, fields in (("program_ids", ("address",)), ("instructions", ("name", "context")),
                         ("contexts", ("name", "fields")), ("cpi_sites", ("primitive", "target_account_hint", "handler_context", "program_type_hint"))):
        def declared(snapshot):
            def value(row, field):
                if field == "fields":
                    return [{k: v for k, v in account.items() if k != "evidence_ids"} for account in row[field]]
                return row[field]
            return [{field: value(row, field) for field in fields} for row in snapshot["source"][kind]]

        a, b = declared(before), declared(after)
        if a != b:
            refs = old["evidence_ids"] + new["evidence_ids"]
            refs += [eid for item in (before, after) for row in item["source"][kind] for eid in row["evidence_ids"]]
            add("source", kind, "declared-surface-changed", a, b, refs)
    return rows
