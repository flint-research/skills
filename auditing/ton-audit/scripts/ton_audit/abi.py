"""Normalize supported TON Core/Tact and Tolk ABI declarations with provenance."""

from __future__ import annotations

from .records import (
    Evidence,
    File,
    array,
    canonical,
    digest,
    identifier,
    label,
    object_value,
)

TOLK_SECTIONS = {
    "incoming_messages": "internal-message",
    "incoming_external": "external-message",
    "outgoing_messages": "outgoing-message",
    "emitted_events": "event",
}
DESCRIPTIVE = {"description", "docs", "comment"}


def _list(obj, name):
    value = obj.get(name)
    return [] if value is None else array(value, name, 1024)


def _uint(value, name, size=32):
    if type(value) is not int or not 0 <= value < 1 << size:
        raise ValueError(f"{name} must be an unsigned integer fitting in {size} bits")
    return value


def _optional_uint(value, name, size=32):
    return None if value is None else _uint(value, name, size)


def _field_names(items):
    names = [identifier(object_value(item, "ABI field").get("name"), "ABI field name") for item in items]
    if len(set(names)) != len(names):
        raise ValueError("duplicate ABI field name")
    return names


def _tact_ref(value):
    obj = object_value(value, "TON Core ABI type reference")
    kind = obj.get("kind")
    if kind == "simple":
        ref = {"kind": kind, "type": label(obj.get("type"), "ABI type")}
        if obj.get("optional") is not None and type(obj["optional"]) is not bool:
            raise ValueError("invalid ABI optional flag")
        ref["optional"] = obj.get("optional") is True
        formats = ("format",)
    elif kind == "dict":
        ref = {"kind": kind, "key": label(obj.get("key"), "ABI dictionary key"),
               "value": label(obj.get("value"), "ABI dictionary value")}
        formats = ("format", "keyFormat", "valueFormat")
    else:
        raise ValueError("unsupported TON Core ABI type reference")
    for name in formats:
        value = obj.get(name)
        if not (value is None or type(value) in (int, bool, str)):
            raise ValueError("ABI serialization format must be a string, integer, boolean or null")
        if type(value) is str:
            label(value, "ABI serialization format")
        ref[name] = value
    return ref


def _entry(file, evidence, pointer, category, name, semantics, *, tag=None, bits=None, fields=None):
    description = f"Supplied ABI {category} declaration"
    ref = evidence.add(file, "artifact", {"file": file.path, "json_pointer": pointer}, description,
                       ["Supplied ABI describes an interface. Compiler and deployment provenance are unverified."])
    return {"category": category, "name": name, "signature_sha256": digest(canonical(semantics)),
            "tag": tag, "tag_bits": bits, "fields": fields, "evidence_ids": [ref]}


def _core(doc, file, evidence):
    rows = []
    fields = {}
    for index, row in enumerate(_list(doc, "types")):
        item = object_value(row, "TON Core ABI type")
        name = identifier(item.get("name"), "ABI type name")
        if name in fields:
            raise ValueError("duplicate ABI type name")
        members = _list(item, "fields")
        names = _field_names(members)
        members = [(f["name"], _tact_ref(f.get("type"))) for f in members]
        tag = _optional_uint(item.get("header"), "ABI type header")
        fields[name] = tag
        rows.append(_entry(file, evidence, f"/types/{index}", "type", name, [tag, members],
                           tag=tag, bits=32 if tag is not None else None, fields=names))
    for index, row in enumerate(_list(doc, "receivers")):
        item = object_value(row, "ABI receiver")
        channel = item.get("receiver")
        if channel not in ("internal", "external"):
            raise ValueError("unsupported TON Core ABI receiver channel")
        message = object_value(item.get("message"), "ABI receiver message")
        kind = message.get("kind")
        tag = None
        if kind == "typed":
            name = identifier(message.get("type"), "ABI receiver type")
            tag = fields.get(name)
        elif kind == "text":
            selector = message.get("text")
            if selector is not None and (not isinstance(selector, str) or len(selector) > 4096):
                raise ValueError("ABI text selector must be a bounded string")
            name = "<text>" if selector is None else "<text:" + digest(selector.encode()) + ">"
        elif kind in ("empty", "any"):
            name = f"<{kind}>"
        else:
            raise ValueError("unsupported TON Core ABI receiver message")
        rows.append(_entry(file, evidence, f"/receivers/{index}", f"{channel}-message", name, [kind, name, tag],
                           tag=tag, bits=32 if tag is not None else None))
    for index, row in enumerate(_list(doc, "getters")):
        item = object_value(row, "ABI getter")
        args = _list(item, "arguments")
        name = identifier(item.get("name"), "ABI getter name")
        ret = item.get("returnType")
        names = _field_names(args)
        body = [_optional_uint(item.get("methodId"), "ABI getter method ID"),
                [(a["name"], _tact_ref(a.get("type"))) for a in args],
                _tact_ref(ret) if ret is not None else None]
        rows.append(_entry(file, evidence, f"/getters/{index}", "getter", name, body, fields=names))
    return rows


class IndexedTypes:
    def __init__(self, rows):
        self.rows = rows
        self.cache = {}
        self.active = set()

    def index(self, value):
        if type(value) is not int or not 0 <= value < len(self.rows):
            raise ValueError("invalid Tolk ABI type-table index")
        return value

    def hash(self, value):
        idx = self.index(value)
        if idx in self.cache:
            return self.cache[idx]
        if idx in self.active or len(self.active) >= 64:
            raise ValueError("cyclic or excessively deep Tolk ABI type table")
        kind = object_value(self.rows[idx], "Tolk type").get("kind")
        identifier(kind, "Tolk type kind")
        self.active.add(idx)
        result = digest(canonical(self.normalize(self.rows[idx])))
        self.active.remove(idx)
        self.cache[idx] = result
        return result

    def normalize(self, obj):
        if isinstance(obj, list):
            return [self.normalize(value) for value in obj]
        if not isinstance(obj, dict):
            return obj
        result = {}
        for key, value in obj.items():
            if key in DESCRIPTIVE:
                continue
            if key.endswith("ty_idx"):
                result[key] = [self.hash(item) for item in value] if isinstance(value, list) else self.hash(value)
            else:
                result[key] = self.normalize(value)
        return result

    def name(self, value):
        idx = self.index(value)
        obj = object_value(self.rows[idx], "Tolk type")
        for field in ("struct_name", "alias_name", "enum_name"):
            if field in obj:
                return identifier(obj[field], "Tolk referenced type")
        return "<type:" + self.hash(idx) + ">"


def _tolk(doc, file, evidence):
    if doc.get("abi_schema_version") != "1.0":
        raise ValueError("Tolk ABI schema version 1.0 is required")
    types = IndexedTypes(array(doc.get("unique_types"), "Tolk ABI type table", 8192))
    rows, tags = [], {}
    for index, raw in enumerate(_list(doc, "declarations")):
        obj = object_value(raw, "Tolk ABI declaration")
        name = identifier(obj.get("name"), "Tolk declaration name")
        if obj.get("kind") not in ("struct", "alias", "enum"):
            raise ValueError("unsupported Tolk ABI declaration kind")
        prefix = obj.get("prefix")
        tag, width = None, None
        if prefix is not None:
            prefix = object_value(prefix, "Tolk type prefix")
            width = _uint(prefix.get("prefix_len"), "Tolk prefix length", 8)
            if width > 64:
                raise ValueError("Tolk prefix length exceeds 64 bits")
            tag = _uint(prefix.get("prefix_num"), "Tolk prefix value", width)
        if name in tags:
            raise ValueError("duplicate Tolk declaration")
        tags[name] = (tag, width)
        rows.append(_entry(file, evidence, f"/declarations/{index}", "type", name, types.normalize(obj),
                           tag=tag, bits=width, fields=_field_names(_list(obj, "fields"))))
    for section, category in TOLK_SECTIONS.items():
        for index, raw in enumerate(_list(doc, section)):
            obj = object_value(raw, "Tolk ABI message")
            name = types.name(obj.get("body_ty_idx"))
            tag, width = tags.get(name, (None, None))
            rows.append(_entry(file, evidence, f"/{section}/{index}", category, name, types.normalize(obj),
                               tag=tag, bits=width))
    for index, raw in enumerate(_list(doc, "get_methods")):
        obj = object_value(raw, "Tolk ABI getter")
        name = identifier(obj.get("name"), "Tolk getter name")
        rows.append(_entry(file, evidence, f"/get_methods/{index}", "getter", name, types.normalize(obj),
                           fields=_field_names(_list(obj, "parameters"))))
    if doc.get("storage") is not None:
        obj = object_value(doc["storage"], "Tolk ABI storage")
        rows.append(_entry(file, evidence, "/storage", "storage", types.name(obj.get("storage_ty_idx")),
                           types.normalize(obj)))
    for section, cat in (("struct_instantiations", "struct-instantiation"), ("alias_instantiations", "alias-instantiation")):
        for index, raw in enumerate(_list(doc, section)):
            obj = object_value(raw, "Tolk ABI instantiation")
            name = types.name(obj.get("ty_idx")) + ":" + types.hash(obj.get("ty_idx"))
            rows.append(_entry(file, evidence, f"/{section}/{index}", cat, name, types.normalize(obj)))
    return rows


def normalize(file: File, evidence: Evidence):
    doc = file.json()
    if "abi_schema_version" in doc:
        family, name = "tolk-1.0", identifier(doc.get("contract_name"), "Tolk contract name")
        rows = _tolk(doc, file, evidence)
        compiler = label(doc["compiler_version"], "Tolk compiler version") if doc.get("compiler_version") else None
    elif set(doc) & {"receivers", "getters", "types"}:
        family = "ton-core"
        name = identifier(doc["name"], "contract name") if doc.get("name") else None
        rows = _core(doc, file, evidence)
        compiler = None
    else:
        raise ValueError("expected TON Core/Tact ContractABI or Tolk ABI schema 1.0")
    keys = {(r["category"], r["name"]) for r in rows}
    if len(keys) != len(rows):
        raise ValueError("duplicate ABI declaration")
    ref = evidence.add(file, "artifact", {"file": file.path, "json_pointer": ""}, "Supplied TON ABI")
    return {"format": family, "contract": name, "compiler_version": compiler,
            "entries": sorted(rows, key=lambda r: (r["category"], r["name"])), "evidence_ids": [ref]}
