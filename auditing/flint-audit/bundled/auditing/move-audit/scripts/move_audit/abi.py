"""Normalize supplied Aptos module ABIs and legacy Sui normalized modules."""

from __future__ import annotations

import re

from .records import array, identifier, object_value
from .source import ABILITIES, MODULE_ADDR, module_address

PRIMITIVES = {"bool", "u8", "u16", "u32", "u64", "u128", "u256", "address", "signer"}
MOVE_TYPE = re.compile(r"[A-Za-z0-9_&:<> ,()*+|\t]+")
ADDRESS_TAG = re.compile(r"(?<![A-Za-z0-9_])0[xX][0-9a-fA-F]{1,64}(?=::)")


def _required_hex(value):
    if not isinstance(value, str) or not MODULE_ADDR.fullmatch(value):
        raise ValueError("ABI module address must be a hexadecimal Move address")
    return module_address(value)


def _aptos_type(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 1024 or not MOVE_TYPE.fullmatch(value):
        raise ValueError("unsupported Aptos ABI type spelling")
    mutable = re.match(r"\s*&\s*mut\s+", value)
    if mutable:
        value = value[mutable.end():]
    value = re.sub(r"\s+", "", value)
    if not value:
        raise ValueError("empty Aptos ABI type")
    value = ADDRESS_TAG.sub(lambda m: module_address(m[0]), value)
    return "&mut " + value if mutable else value


def _sui_type(value, depth=0):
    if depth > 48:
        raise ValueError("Sui type nesting limit exceeded")
    if isinstance(value, str):
        if value.lower() not in PRIMITIVES:
            raise ValueError("unsupported Sui normalized primitive")
        return value.lower()
    if not isinstance(value, dict) or len(value) != 1:
        raise ValueError("invalid Sui normalized type")
    (kind, data), = value.items()
    if kind == "TypeParameter":
        if type(data) is not int or not 0 <= data < 1024:
            raise ValueError("invalid Sui type-parameter index")
        return f"T{data}"
    if kind in ("Vector", "Reference", "MutableReference"):
        sub = _sui_type(data, depth + 1)
        return {"Vector": f"vector<{sub}>", "Reference": f"&{sub}", "MutableReference": f"&mut {sub}"}[kind]
    if kind in ("Struct", "Datatype"):
        obj = object_value(data, "Sui struct tag")
        tag = "::".join((_required_hex(obj.get("address")), identifier(obj.get("module")), identifier(obj.get("name"))))
        args = [_sui_type(v, depth + 1) for v in array(obj.get("typeArguments", []), "Sui type arguments", 128)]
        if args:
            tag += "<" + ",".join(args) + ">"
        if len(tag) > 8192:
            raise ValueError("Sui normalized type exceeds the display limit")
        return tag
    raise ValueError("unsupported Sui normalized type")


def _abilities(value):
    if isinstance(value, dict):
        value = value.get("abilities")
    result = []
    for item in array(value, "ability set", 4):
        if not isinstance(item, str) or item.lower() not in ABILITIES:
            raise ValueError("unsupported Move ability")
        result.append(item.lower())
    if len(result) != len(set(result)):
        raise ValueError("duplicate Move ability")
    return sorted(result)


def _flag(obj, key, default=None):
    value = obj.get(key, default)
    if value is not None and type(value) is not bool:
        raise ValueError(f"invalid {key} flag")
    return value


def _type_params(data, dialect, layout=False):
    names = []
    for raw in array(data, "type parameters", 128):
        obj = object_value(raw, "type parameter")
        if dialect == "sui" and not layout:
            value, phantom = obj, None
        else:
            value = obj.get("constraints")
            phantom = _flag(obj, "isPhantom" if dialect == "sui" else "is_phantom") if layout else None
        names.append({"abilities": _abilities(value), "phantom": phantom})
    return names


def _members(obj, key, dialect, pointer):
    raw = obj.get(key, {} if dialect == "sui" else [])
    if dialect == "sui":
        data = object_value(raw, key)
        if len(data) > 1024:
            raise ValueError("too many ABI declarations")
        for name, value in data.items():
            yield identifier(name, "ABI member name"), object_value(value, "ABI member"), f"{pointer}/{key}/{name}"
    else:
        for index, value in enumerate(array(raw, key, 1024)):
            item = object_value(value, "ABI member")
            yield identifier(item.get("name"), "ABI member name"), item, f"{pointer}/{key}/{index}"


def _fields(rows, normalizer):
    result = []
    for entry in array(rows, "layout fields", 512):
        item = object_value(entry, "layout field")
        name = item.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}|[0-9]{1,3}", name):
            raise ValueError("invalid ABI field name")
        result.append({"name": name, "type": normalizer(item.get("type"))})
    if len({row["name"] for row in result}) != len(result):
        raise ValueError("duplicate ABI field name")
    return result


def _variants(rows, normalizer):
    if isinstance(rows, dict):
        items = list(rows.items())
        if len(items) > 256:
            raise ValueError("too many ABI variants")
    else:
        variants = [object_value(row, "ABI variant") for row in array(rows, "ABI variants", 256)]
        items = [(v.get("name"), v) for v in variants]
    result = [{"name": identifier(name, "ABI variant name"),
               "fields": _fields(v.get("fields", []) if isinstance(v, dict) else v, normalizer)} for name, v in items]
    if len({row["name"] for row in result}) != len(result):
        raise ValueError("duplicate ABI variant name")
    return result


def _id(value, dialect):
    if dialect == "sui":
        item = object_value(value, "Sui friend module")
        address, name = item.get("address"), item.get("name")
    else:
        if not isinstance(value, str) or value.count("::") != 1:
            raise ValueError("invalid Aptos friend module ID")
        address, name = value.split("::", 1)
    return "::".join((_required_hex(address), identifier(name)))


def _cite(book, file, pointer, observation):
    return [book.add(file, "artifact", {"file": file.path, "json_pointer": pointer}, observation,
                     ["Supplied interface. Build and deployment provenance are unverified."])]


def _normalize(doc, pointer, dialect, book, file):
    sui = dialect == "sui"
    fn_key = "exposedFunctions" if sui else "exposed_functions"
    if fn_key not in doc or "structs" not in doc:
        raise ValueError(f"{dialect} ABI requires {fn_key} and structs")
    typ = _sui_type if sui else _aptos_type
    module = "::".join((_required_hex(doc.get("address")), identifier(doc.get("name"), "ABI module name")))
    functions, layouts = [], []
    for name, fn, at in _members(doc, fn_key, dialect, pointer):
        vis = fn.get("visibility")
        if not isinstance(vis, str) or vis.lower() not in ("private", "public", "friend", "package"):
            raise ValueError("invalid ABI function visibility")
        entry = _flag(fn, "isEntry" if sui else "is_entry")
        if entry is None:
            raise ValueError("ABI function needs an entry flag")
        functions.append({
            "name": name, "visibility": vis.lower(), "entry": entry, "view": None if sui else _flag(fn, "is_view"),
            "type_parameters": _type_params(fn.get("typeParameters" if sui else "generic_type_params", []), dialect),
            "parameters": [typ(t) for t in array(fn.get("parameters" if sui else "params"), "function parameters", 256)],
            "returns": [typ(t) for t in array(fn.get("return"), "function return types", 256)],
            "evidence_ids": _cite(book, file, at, f"ABI function {name}"),
        })
    for section in ("structs", "enums"):
        for name, row, at in _members(doc, section, dialect, pointer):
            kind = "enum" if section == "enums" or row.get("is_enum") is True else "struct"
            layouts.append({
                "name": name, "kind": kind, "abilities": _abilities(row.get("abilities")),
                "type_parameters": _type_params(row.get("typeParameters" if sui else "generic_type_params", []), dialect, True),
                "fields": _fields(row.get("fields", []), typ), "variants": _variants(row.get("variants", []), typ),
                "native": _flag(row, "is_native"), "event": _flag(row, "is_event"),
                "evidence_ids": _cite(book, file, at, f"ABI {kind} {name}"),
            })
    if len({r["name"] for r in functions}) != len(functions) or len({r["name"] for r in layouts}) != len(layouts):
        raise ValueError("duplicate ABI declaration")
    return {"module": module, "friends": sorted({_id(row, dialect) for row in array(doc.get("friends", []), "friends", 256)}),
            "functions": sorted(functions, key=lambda row: row["name"]), "layouts": sorted(layouts, key=lambda row: row["name"]),
            "evidence_ids": _cite(book, file, pointer, "Supplied Move ABI module")}


def normalize(file, dialect, book):
    obj = file.json()
    if dialect == "aptos":
        if "abi" in obj:
            return [_normalize(object_value(obj["abi"], "Aptos ABI"), "/abi", dialect, book, file)]
        return [_normalize(obj, "", dialect, book, file)]
    if "result" in obj and "jsonrpc" in obj:
        obj, prefix = object_value(obj["result"], "Sui normalized module result"), "/result"
    else:
        prefix = ""
    if "exposedFunctions" in obj:
        return [_normalize(obj, prefix, dialect, book, file)]
    if not obj or len(obj) > 128:
        raise ValueError("expected a Sui normalized module or bounded module map")
    modules = []
    for name, v in sorted(obj.items()):
        identifier(name, "Sui module map key")
        item = object_value(v, "Sui normalized module")
        if item.get("name") != name:
            raise ValueError("Sui module map key does not match module name")
        modules.append(_normalize(item, f"{prefix}/{name}", dialect, book, file))
    return modules
