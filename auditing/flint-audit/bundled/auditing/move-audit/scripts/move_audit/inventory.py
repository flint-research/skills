"""Build comparable Move interface, authority and layout records."""

from __future__ import annotations

from collections import Counter

import tomllib

from . import SCHEMA_VERSION, abi
from .records import Inputs, canonical, digest, label, object_value, project_path
from .source import MODULE_ADDR, Scanner, module_address

SOURCE_KEYS = ("modules", "functions", "layouts", "markers", "friends")
DIALECT_GAPS = {
    "sui": "Object ownership mode, shared-object authorization and UpgradeCap custody require separate evidence.",
    "aptos": "Signer delegation, resources at specific addresses and package upgrade policy enforcement need independent evidence.",
}
GENERAL_GAPS = [
    "Source facts are lexical. Imported aliases, generics, macros and effective call paths require manual review.",
    "VM behavior, package provenance and deployed state are unverified.",
]


def _manifest(file, book):
    document = tomllib.loads(file.text)
    package = object_value(document.get("package"), "manifest package")
    addresses = object_value(document.get("addresses", {}), "manifest addresses")
    normal = {}
    for name, address in addresses.items():
        name = label(name, "named address")
        normal[name] = module_address(address) if isinstance(address, str) and MODULE_ADDR.fullmatch(address) else None
    dependencies = []
    for name, definition in object_value(document.get("dependencies", {}), "manifest dependencies").items():
        name = label(name, "dependency name")
        if isinstance(definition, dict):
            kind = next((k for k in ("git", "local", "on-chain") if k in definition), "other")
        else:
            kind = "other"
        dependencies.append({"name": name, "kind": kind})
    result = {
        "name": label(package.get("name"), "package name"), "addresses": normal,
        "dependencies": sorted(dependencies, key=lambda row: row["name"]),
        "evidence_ids": [book.add(file, "artifact", {"file": file.path}, "Supplied Move package manifest")],
    }
    for key in ("edition", "upgrade_policy"):
        result[key] = label(package[key], key) if key in package else None
    return result


def _resolved(qualified, manifest):
    address, _, name = qualified.partition("::")
    if MODULE_ADDR.fullmatch(address):
        return qualified
    found = (manifest or {}).get("addresses", {}).get(address)
    return f"{found}::{name}" if found else None


def _disagreements(source, modules, manifest, gaps):
    by_module = {m["module"]: m for m in modules}
    issues = []
    missing_named = set()
    for key, attr in (("functions", "functions"), ("layouts", "layouts")):
        for row in source[key]:
            if row.get("test_only"):
                continue
            resolved = _resolved(row["module"], manifest)
            if resolved is None:
                if modules:
                    missing_named.add(row["module"])
                continue
            module = by_module.get(resolved)
            if module is None:
                continue
            match = next((r for r in module[attr] if r["name"] == row["name"]), None)
            if match is None:
                continue
            attrs = ("visibility", "entry") if key == "functions" else ("kind", "abilities")
            for field in attrs:
                # Compilers may represent package-scoped visibility as friend.
                if field == "visibility" and row[field] == "package" and match[field] == "friend":
                    continue
                if row[field] != match[field]:
                    issues.append({"module": resolved, "member": row["name"], "field": field,
                                   "source": row[field], "abi": match[field],
                                   "evidence_ids": row["evidence_ids"] + match["evidence_ids"]})
            if key == "functions" and match["view"] is not None and row["view_attribute"] != match["view"]:
                issues.append({"module": resolved, "member": row["name"], "field": "view",
                               "source": row["view_attribute"], "abi": match["view"],
                               "evidence_ids": row["evidence_ids"] + match["evidence_ids"]})
            if key == "layouts":
                left = [f["name"] for f in row["fields"]]
                right = [f["name"] for f in match["fields"]]
                if left != right:
                    issues.append({"module": resolved, "member": row["name"], "field": "field-sequence",
                                   "source": left, "abi": right, "evidence_ids": row["evidence_ids"] + match["evidence_ids"]})
    if missing_named:
        gaps.append("Some source-to-ABI joins require unresolved named addresses. Supply the matching Move.toml.")
    return issues


def snapshot(root, dialect, scopes, abi_paths, manifest_path, book):
    inputs = Inputs(root)
    scopes = [project_path(value).as_posix() for value in scopes]
    files, gaps = inputs.source_files(scopes)
    if not files and not abi_paths:
        raise ValueError("select Move source with --source or an interface export with --abi")
    facts = {key: [] for key in SOURCE_KEYS}
    for file in files:
        for key, rows in Scanner(file, dialect, book).collect().items():
            facts[key].extend(rows)
    artifacts = []
    for path in sorted(set(abi_paths)):
        artifacts.extend(abi.normalize(inputs.read(path), dialect, book))
    ids = [row["module"] for row in artifacts]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate ABI module across supplied files")
    source_ids = [row["module"] for row in facts["modules"]]
    if len(source_ids) != len(set(source_ids)):
        raise ValueError("duplicate source module declarations. Narrow source scope to one revision")
    manifest = _manifest(inputs.read(manifest_path), book) if manifest_path else None
    if not facts["modules"]:
        gaps.append("No Move module declarations recognized in the source scope.")
    if not artifacts:
        gaps.append("No compiled interface export supplied.")
    if manifest is None:
        gaps.append("No Move.toml supplied. Named addresses and dependency declarations are unreviewed.")
    drift = _disagreements(facts, artifacts, manifest, gaps)
    inventory = {
        "schema_version": SCHEMA_VERSION, "dialect": dialect, "analysis_kind": "lexical-and-supplied-abi",
        "source_scope": scopes, "source_files": [f.path for f in files], "modules": facts["modules"],
        "abi_modules": sorted(artifacts, key=lambda row: row["module"]), "manifest": manifest,
        "coverage_gaps": sorted(set(gaps + GENERAL_GAPS + [DIALECT_GAPS[dialect]])),
    }
    authority = {"schema_version": SCHEMA_VERSION, "dialect": dialect, "functions": facts["functions"],
                 "markers": facts["markers"], "friends": facts["friends"], "declaration_differences": drift}
    layouts = {"schema_version": SCHEMA_VERSION, "dialect": dialect, "layouts": facts["layouts"]}
    return inputs, inventory, authority, layouts


def _strip(item):
    if isinstance(item, dict):
        return {key: _strip(value) for key, value in item.items() if key != "evidence_ids"}
    if isinstance(item, list):
        return [_strip(row) for row in item]
    return item


def _abi_entries(modules):
    result = {}
    for mod in modules:
        prefix = mod["module"]
        result[(prefix, "module", prefix)] = {"friends": mod["friends"], "evidence_ids": mod["evidence_ids"]}
        for group, kind in (("functions", "function"), ("layouts", "layout")):
            for row in mod[group]:
                result[(prefix, kind, row["name"])] = row
    return result


def compare(old, new, book):
    a, aa, al = old
    b, ba, bl = new
    changes = []
    notes = [
        "Review compatibility with stored values, clients and package authority separately.",
        "Matching reported declarations do not establish VM or on-chain equivalence.",
    ]

    def add(section, name, left, right, refs):
        changes.append({"section": section, "name": name, "before": _strip(left), "after": _strip(right),
                        "evidence_ids": sorted(set(refs))})

    if a["abi_modules"] and b["abi_modules"]:
        left, right = _abi_entries(a["abi_modules"]), _abi_entries(b["abi_modules"])
        for key in sorted(left.keys() | right.keys()):
            prior, current = left.get(key), right.get(key)
            if _strip(prior) != _strip(current):
                refs = (prior or {}).get("evidence_ids", []) + (current or {}).get("evidence_ids", [])
                if prior is None:
                    refs += [e for module in a["abi_modules"] for e in module["evidence_ids"]]
                if current is None:
                    refs += [e for module in b["abi_modules"] for e in module["evidence_ids"]]
                add("abi-" + key[1], key[0] if key[1] == "module" else key[0] + "::" + key[2], prior, current, refs)
    else:
        notes.append("ABI comparison requires interface exports for both revisions.")
    if a["modules"] and b["modules"]:
        for name, left, right in (
            ("modules", a["modules"], b["modules"]), ("functions", aa["functions"], ba["functions"]),
            ("layouts", al["layouts"], bl["layouts"]), ("markers", aa["markers"], ba["markers"]),
            ("friends", aa["friends"], ba["friends"]),
        ):
            left = [row for row in left if not row.get("test_only")]
            right = [row for row in right if not row.get("test_only")]
            ld = [digest(canonical(_strip(row))) for row in left]
            rd = [digest(canonical(_strip(row))) for row in right]
            prior, current = Counter(ld), Counter(rd)
            if prior != current:
                removed = [row for row, key in zip(left, ld) if prior[key] > current[key]]
                added = [row for row, key in zip(right, rd) if current[key] > prior[key]]
                refs = [e for row in removed + added for e in row["evidence_ids"]]
                add("source", name, removed, added, refs)
            elif name == "markers" and ld != rd:
                add("source-order", name, left, right, [e for row in left + right for e in row["evidence_ids"]])
    else:
        notes.append("Source comparison requires recognized modules in both revisions.")
    if not (a["modules"] and b["modules"] or a["abi_modules"] and b["abi_modules"]):
        raise ValueError("no comparable declarations. Provide matching inputs on both sides")
    if a["manifest"] and b["manifest"] and _strip(a["manifest"]) != _strip(b["manifest"]):
        add("manifest", "Move.toml", a["manifest"], b["manifest"],
            a["manifest"]["evidence_ids"] + b["manifest"]["evidence_ids"])
    refs = sorted({ref for change in changes for ref in change["evidence_ids"]})
    return {"schema_version": SCHEMA_VERSION, "dialect": a["dialect"], "changes": changes,
            "status": "differences-observed" if changes else "same-reported-surface",
            "evidence": [book.rows[ref] for ref in refs], "limitations": notes}
