"""Compare supplied compiler artifacts without compiling, executing or contacting a chain."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .localio import read_json
from .localio import read_text

HEX = re.compile(r"[0-9a-fA-F]+")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _runtime(text: object, label: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{label} must be a hex string")
    text = text.strip().removeprefix("0x").removeprefix("0X")
    if len(text) % 2 or not HEX.fullmatch(text):
        raise ValueError(f"{label} contains empty, malformed or unlinked bytecode")
    return bytes.fromhex(text)


def _object(data: dict, keys: list[str]) -> object:
    current = data
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            raise ValueError(f"compiler artifact is missing {key}")
        current = current[key]
    return current


def _contract(data: dict, contract: str | None) -> dict:
    if contract is None:
        return data
    source, sep, name = contract.rpartition(":")
    if not sep or not source or not name:
        raise ValueError("use --contract SOURCE:NAME for Solidity standard JSON output")
    result = _object(data, ["contracts", source, name])
    if not isinstance(result, dict):
        raise ValueError("selected contract entry must be an object")
    return result


def compare_runtime(artifact: Path, observed_hex: Path, contract: str | None) -> dict:
    artifact_data = read_json(artifact)
    data = _contract(artifact_data, contract)
    source = contract.rpartition(":")[0] if contract else None
    sources = artifact_data.get("sources")
    source_entry = sources.get(source) if isinstance(sources, dict) else None
    ast = source_entry.get("ast") if isinstance(source_entry, dict) else data.get("ast")
    entry = _object(data, ["evm", "deployedBytecode"]) if contract else data.get("deployedBytecode")
    expected = _runtime(entry.get("object") if isinstance(entry, dict) else entry, "artifact runtime")
    observed = _runtime(read_text(observed_hex), "supplied runtime")
    metadata = data.get("metadata")
    if isinstance(metadata, str):
        try:
            metadata = json.loads(metadata)
        except (ValueError, RecursionError):
            metadata = None
    metadata = metadata if isinstance(metadata, dict) else {}
    compiler = metadata.get("compiler")
    settings = metadata.get("settings")
    settings = settings if isinstance(settings, dict) else {}
    references = entry if isinstance(entry, dict) else {}
    return {
        "schema_version": "1.0",
        "status": "exact-match" if expected == observed else "mismatch",
        "artifact": {"bytes": len(expected), "sha256": _digest(expected)},
        "supplied": {"bytes": len(observed), "sha256": _digest(observed)},
        "compiler": compiler.get("version") if isinstance(compiler, dict) else None,
        "settings_sha256": _digest(json.dumps(settings, sort_keys=True, separators=(",", ":")).encode()) if settings else None,
        "source_ast_available": isinstance(ast, dict) and ast.get("nodeType") == "SourceUnit",
        "source_map_available": isinstance(references.get("sourceMap"), str),
        "link_references_present": bool(references.get("linkReferences")),
        "immutable_references_present": bool(references.get("immutableReferences")),
        "limitations": [
            "Exact byte comparison includes compiler metadata and any linked or immutable values.",
            "The supplied bytes and compiler artifact are local inputs with unverified provenance.",
        ],
    }


def _layout(path: Path, contract: str | None) -> tuple[list, dict]:
    data = _contract(read_json(path), contract)
    data = data.get("storageLayout", data)
    if not isinstance(data, dict) or not isinstance(data.get("storage"), list):
        raise ValueError("storageLayout.storage must be an array")
    if data.get("types") is None and not data["storage"]:
        return [], {}
    if not isinstance(data.get("types"), dict):
        raise ValueError("storageLayout.types must be an object for nonempty storage")
    return data["storage"], data["types"]


def _slot(value: object) -> int:
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,78}", value):
        return int(value)
    raise ValueError("invalid storage slot")


def _field(field: object) -> tuple[int, int, str]:
    if not isinstance(field, dict) or type(field.get("offset")) is not int or not 0 <= field["offset"] < 32:
        raise ValueError("invalid storage field or offset")
    if not isinstance(field.get("type"), str):
        raise ValueError("storage field type must be an identifier")
    return _slot(field.get("slot")), field["offset"], field["type"]


def _shape(type_id: str, types: dict, budget: list[int], active: tuple = ()) -> tuple:
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("storage type graph exceeds the traversal limit")
    if type_id in active:
        return ("recursive", len(active) - active.index(type_id))
    if len(active) >= 64:
        raise ValueError("storage type graph exceeds the depth limit")
    value = types.get(type_id)
    if not isinstance(value, dict) or not isinstance(value.get("encoding"), str):
        raise ValueError("storage type is missing or malformed")
    if not isinstance(value.get("label"), str):
        raise ValueError("storage type has no label")
    width = _slot(value.get("numberOfBytes"))
    active = (*active, type_id)
    specific = tuple(
        (name, _shape(value[name], types, budget, active)) for name in ("key", "value", "base")
        if isinstance(value.get(name), str)
    )
    if any(name in value and not isinstance(value[name], str) for name in ("key", "value", "base")):
        raise ValueError("storage type reference must be an identifier")
    if "members" in value:
        if not isinstance(value["members"], list):
            raise ValueError("storage members must be an array")
        fields = [_field(member) for member in value["members"]]
        members = tuple((slot, offset, _shape(kind, types, budget, active)) for slot, offset, kind in sorted(fields))
        return value["encoding"], width, specific, members
    return value["encoding"], width, value["label"], specific


def _fields(path: Path, contract: str | None) -> dict:
    storage, types = _layout(path, contract)
    result = {}
    budget = [50000]
    for field in storage:
        slot, offset, kind = _field(field)
        key = (slot, offset)
        if key in result:
            raise ValueError("duplicate storage slot and offset")
        result[key] = _shape(kind, types, budget), field.get("label")
    return result


def compare_storage(old: Path, new: Path, old_contract: str | None, new_contract: str | None) -> dict:
    before, after = _fields(old, old_contract), _fields(new, new_contract)
    changes = []
    for slot, offset in sorted(before.keys() | after.keys()):
        left, right = before.get((slot, offset)), after.get((slot, offset))
        if left == right:
            continue
        if left is None:
            change = "added"
        elif right is None:
            change = "removed"
        elif left[0] != right[0]:
            change = "type-changed"
        else:
            change = "label-changed"
        changes.append({"slot": str(slot), "offset": offset, "change": change})
    return {
        "schema_version": "1.0",
        "status": "differences-observed" if changes else "same-reported-layout",
        "changes": changes,
        "limitations": [
            "Compares supplied compiler layout entries by slot, offset and structural type.",
            "Does not establish upgrade safety, storage semantic equivalence, or coverage of assembly and namespaces.",
        ],
    }
