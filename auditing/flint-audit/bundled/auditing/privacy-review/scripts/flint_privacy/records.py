"""Bounded reads, format checks and privacy-preserving provenance."""

from __future__ import annotations

import hashlib
import json
import re
import stat
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from . import SCHEMA_VERSION

MAX_BYTES = 2 * 1024 * 1024
SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "input-1.0.json"
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "null": type(None)}


def checked_path(path: Path) -> Path:
    if ".." in path.parts:
        raise ValueError("parent traversal is not allowed")
    path = path.absolute()
    if any(part.is_symlink() for part in (*reversed(path.parents), path)):
        raise ValueError("symlink paths are not allowed")
    return path


def relative(root: Path, value: str) -> Path:
    if not value or "\\" in value or ":" in value or any(ord(c) < 32 for c in value):
        raise ValueError("input paths must be project-relative POSIX paths")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("input paths must stay within the project")
    return checked_path(root / path)


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("input contains a duplicate JSON key")
        result[key] = value
    return result


def invalid_number(_value):
    raise ValueError("input contains a nonfinite number")


def read(path: Path):
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("input must be a regular file")
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except OSError:
        raise ValueError("input could not be read") from None
    if len(data) > MAX_BYTES:
        raise ValueError("input exceeds the two MiB limit")
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("input must be valid bounded UTF-8 JSON") from None
    return obj, data


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate(value, schema, definitions, path):
    """Check the keywords used by this package's input schema."""
    if "$ref" in schema:
        return validate(value, definitions[schema["$ref"].rsplit("/", 1)[-1]], definitions, path)
    if "type" in schema:
        choices = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(type(value) is TYPES[name] for name in choices):
            raise ValueError(f"{path} has the wrong JSON type")
    if "const" in schema and value != schema["const"] or "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{path} has an unsupported value")
    if type(value) is dict:
        props = schema.get("properties", {})
        if any(k not in value for k in schema.get("required", [])):
            raise ValueError(f"{path} is missing required fields")
        if schema.get("additionalProperties") is False and value.keys() - props.keys():
            raise ValueError(f"{path} has unrecognized fields")
        for key in sorted(props.keys() & value.keys()):
            validate(value[key], props[key], definitions, f"{path}/{key}")
    elif type(value) is list:
        if len(value) > schema.get("maxItems", len(value)) or len(value) < schema.get("minItems", 0):
            raise ValueError(f"{path} has an unsupported number of entries")
        if "items" in schema:
            for idx, item in enumerate(value):
                validate(item, schema["items"], definitions, f"{path}/{idx}")
        if schema.get("uniqueItems") and len({canonical(item) for item in value}) != len(value):
            raise ValueError(f"{path} has duplicate entries")
    elif type(value) is str and "pattern" in schema and not re.fullmatch(schema["pattern"], value):
        raise ValueError(f"{path} has an invalid opaque ID")
    elif type(value) is int and not schema.get("minimum", value) <= value <= schema.get("maximum", value):
        raise ValueError(f"{path} is outside permitted bounds")


def metadata(root: Path, value: str):
    doc, raw = read(relative(root, value))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validate(doc, schema, schema["$defs"], "inventory")
    return doc, digest(raw)


def indexed(records, name):
    result = {record["id"]: record for record in records}
    if len(records) != len(result):
        raise ValueError(f"duplicate {name} ID")
    return result


def now(epoch=None):
    current = datetime.fromtimestamp(epoch, UTC) if epoch is not None else datetime.now(UTC)
    return current.isoformat(timespec="seconds")


class Evidence:
    def __init__(self, timestamp, inventory_digest):
        self.timestamp = timestamp
        self.inventory_digest = inventory_digest
        self.records = {}

    def add(self, pointer, observation, *, sample_summary=None):
        locator = "input:inventory" if sample_summary is None else "input:samples"
        scope_hash = self.inventory_digest if sample_summary is None else None
        key = digest(canonical([locator, scope_hash, pointer, observation, sample_summary]))
        ref = "privacy-" + key
        limitation = ("Supplied inventory declaration. Operational enforcement is unverified."
                      if sample_summary is None else "Aggregate shape observation. Sample values were not retained.")
        self.records[ref] = {
            "schema_version": SCHEMA_VERSION, "evidence_id": ref, "kind": "artifact", "source_locator": locator,
            "location": {"json_pointer": pointer}, "sha256": scope_hash, "observation": observation,
            "limitations": [limitation], "retrieved_at": self.timestamp,
        }
        return ref


def samples(root, path, datasets, evidence):
    doc, _ = read(relative(root, path))
    if type(doc) is not dict or doc.keys() != {"schema_version", "samples"} or doc["schema_version"] != SCHEMA_VERSION:
        raise ValueError("samples must be a v1 object with a samples array")
    batches = doc["samples"]
    if type(batches) is not list or len(batches) > 64:
        raise ValueError("samples array exceeds its batch limit or has the wrong type")
    summaries = []
    for index, batch in enumerate(batches):
        if type(batch) is not dict or batch.keys() != {"dataset_id", "rows"}:
            raise ValueError("invalid sample batch")
        dataset_id = batch["dataset_id"]
        if type(dataset_id) is not str or dataset_id not in datasets:
            raise ValueError("sample batch uses an unknown dataset ID")
        rows = batch["rows"]
        if type(rows) is not list or len(rows) > 512:
            raise ValueError("sample batch exceeds its row limit or has the wrong type")
        declared = {field["id"] for field in datasets[dataset_id]["fields"]}
        extra_rows = 0
        for row in rows:
            if type(row) is not dict or len(row) > 256:
                raise ValueError("a sample row must be a bounded record object")
            extra_rows += bool(row.keys() - declared)
        summary = {"dataset_id": dataset_id, "rows_checked": len(rows), "rows_with_unmapped_fields": extra_rows}
        ref = evidence.add(f"/samples/{index}", "Aggregate sample shape check", sample_summary=summary)
        summaries.append({**summary, "evidence_ids": [ref]})
    return summaries
