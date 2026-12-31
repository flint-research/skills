"""Normalize supplied Anchor IDL entries while keeping source provenance."""

from __future__ import annotations

from .records import Evidence, File, array, canonical, digest, identifier, object_value

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def address(value):
    if value is None:
        return None
    if not isinstance(value, str) or not 32 <= len(value) <= 44:
        raise ValueError("invalid Solana public key")
    result = 0
    for char in value:
        part = BASE58.find(char)
        if part < 0:
            raise ValueError("invalid Solana public key")
        result = result * 58 + part
    leading = len(value) - len(value.lstrip("1"))
    if leading + (result.bit_length() + 7) // 8 != 32:
        raise ValueError("Solana public key must decode to 32 bytes")
    return value


def key(name: str) -> str:
    return name.replace("_", "").casefold()


def _flag(obj: dict, modern: str, legacy: str) -> bool:
    found = [obj[field] for field in (modern, legacy) if field in obj]
    if any(type(value) is not bool for value in found) or len(set(found)) > 1:
        raise ValueError(f"invalid or conflicting IDL {modern} flags")
    return found[0] if found else False


def _bytes(value, name):
    if value is None:
        return None
    items = array(value, name, 256)
    if any(type(item) is not int or not 0 <= item < 256 for item in items):
        raise ValueError(f"{name} must contain bytes")
    return bytes(items).hex()


def _seed(seed: dict) -> dict:
    seed = object_value(seed, "PDA seed")
    kind = seed.get("kind")
    if kind in ("account", "arg"):
        path = seed.get("path")
        if not isinstance(path, str) or len(path) > 200:
            raise ValueError("PDA account and argument seeds need a bounded path")
        return {"kind": kind, "path": ".".join(identifier(p, "PDA seed path") for p in path.split("."))}
    if kind == "const":
        value = seed.get("value")
        if not isinstance(value, list):  # Some legacy IDLs use typed constants.
            return {"kind": kind, "digest": digest(canonical(value)), "size_bytes": None}
        encoded = _bytes(value, "PDA constant seed")
        if len(encoded) > 64:
            raise ValueError("PDA constant seed exceeds 32 bytes")
        return {"kind": kind, "digest": digest(bytes.fromhex(encoded)), "size_bytes": len(encoded) // 2}
    return {"kind": "unknown", "digest": digest(canonical(seed)), "size_bytes": None}


def _pda(obj):
    if obj is None:
        return None
    obj = object_value(obj, "PDA definition")
    seeds = [_seed(seed) for seed in array(obj.get("seeds"), "PDA seeds", 16)]
    program = obj.get("program", obj.get("programId"))
    return {"seeds": seeds, "program": _seed(program) if program is not None else None}


def _evidence(book: Evidence, file: File, pointer: str, name: str) -> str:
    return book.add(file, "artifact", {"file": file.path, "json_pointer": pointer}, name,
                    ["Supplied IDL. Generation and deployment provenance are unverified."])


def _leaves(rows, path, prefix, book, file):
    if len(prefix) > 16:
        raise ValueError("IDL account groups are nested too deeply")
    seen = set()
    for index, raw in enumerate(array(rows, "IDL instruction accounts", 512)):
        row = object_value(raw, "IDL account")
        name = identifier(row.get("name"), "IDL account name")
        if key(name) in seen:
            raise ValueError("duplicate IDL account name within one group")
        seen.add(key(name))
        current = f"{path}/{index}"
        if "accounts" in row:
            yield from _leaves(row["accounts"], current + "/accounts", (*prefix, name), book, file)
        else:
            yield {
                "path": ".".join((*prefix, name)), "signer": _flag(row, "signer", "isSigner"),
                "writable": _flag(row, "writable", "isMut"), "optional": _flag(row, "optional", "isOptional"),
                "address": address(row.get("address")), "pda": _pda(row.get("pda")),
                "evidence_ids": [_evidence(book, file, current, f"IDL account {name}")],
            }


def _without_docs(value):
    if isinstance(value, dict):
        return {k: _without_docs(v) for k, v in value.items() if k != "docs"}
    if isinstance(value, list):
        return [_without_docs(v) for v in value]
    return value


def _types(doc, book, file):
    definitions = {}
    seen = set()
    for section in ("accounts", "types"):
        for index, raw in enumerate(array(doc.get(section, []), f"IDL {section}")):
            item = object_value(raw, "IDL type")
            name = identifier(item.get("name"), "IDL type name")
            acc = definitions.setdefault(name, {"name": name, "discriminator": None, "type_digest": None,
                                                "fields": None, "evidence_ids": []})
            if (section, name) in seen:
                raise ValueError("duplicate IDL type name")
            seen.add((section, name))
            if "discriminator" in item:
                acc["discriminator"] = _bytes(item["discriminator"], "account discriminator")
            if "type" in item:
                definition = object_value(item["type"], "IDL type definition")
                acc["type_digest"] = digest(canonical(_without_docs(definition)))
                fields = definition.get("fields")
                if definition.get("kind") == "struct" and isinstance(fields, list):
                    acc["fields"] = [
                        identifier(field["name"], "IDL field name")
                        for field in fields if isinstance(field, dict) and "name" in field
                    ]
            acc["evidence_ids"].append(_evidence(book, file, f"/{section}/{index}", f"IDL type {name}"))
    return sorted(definitions.values(), key=lambda r: r["name"])


def normalize(file: File, book: Evidence) -> dict:
    doc = file.json()
    metadata = object_value(doc.get("metadata", {}), "IDL metadata")
    instructions = []
    seen = set()
    for index, raw in enumerate(array(doc.get("instructions"), "IDL instructions", 512)):
        item = object_value(raw, "IDL instruction")
        name = identifier(item.get("name"), "IDL instruction name")
        if key(name) in seen:
            raise ValueError("duplicate IDL instruction name")
        seen.add(key(name))
        pointer = f"/instructions/{index}"
        accounts = list(_leaves(item.get("accounts"), pointer + "/accounts", (), book, file))
        if len(accounts) > 512:
            raise ValueError("too many flattened accounts on one instruction")
        instructions.append({
            "name": name, "discriminator": _bytes(item.get("discriminator"), "instruction discriminator"),
            "args_digest": digest(canonical(_without_docs(array(item.get("args", []), "IDL instruction arguments", 512)))),
            "accounts": accounts, "evidence_ids": [_evidence(book, file, pointer, f"IDL instruction {name}")],
        })
    return {
        "address": address(doc.get("address", metadata.get("address"))),
        "instructions": instructions, "types": _types(doc, book, file),
        "evidence_ids": [_evidence(book, file, "", "Supplied Anchor IDL")],
    }
