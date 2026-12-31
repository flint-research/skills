"""Bounded local reads, atomic writes, redaction and schema checks."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from . import PACKAGE

MAX_BYTES = 16 * 1024 * 1024
SECRET = re.compile(
    r"(?P<label>\b(?:token|api[-_]?key|password|secret|private[-_]?key|mnemonic)\s*[:=]\s*)\S+|"
    r"(?P<scheme>\bBearer\s+)(?:(?=\S*\d)\S{8,}|\S{20,})|https?://[^/\s@]+@|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    re.IGNORECASE,
)
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "null": type(None)}


class AuditError(ValueError):
    """A problem the caller can correct."""


def now() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    return (datetime.fromtimestamp(int(epoch), UTC) if epoch else datetime.now(UTC)).isoformat(timespec="seconds")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def redact(value):
    if isinstance(value, str):
        return SECRET.sub(lambda m: (m["label"] or m["scheme"] or "") + "[redacted]", value)
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        return {key: redact(item) for key, item in value.items()}
    return value


def relative(value: str) -> str:
    path = PurePosixPath(value)
    if not value or "\\" in value or path.is_absolute() or ".." in path.parts or any(ord(c) < 32 for c in value):
        raise AuditError(f"use a project-relative POSIX path without traversal: {value!r}")
    return path.as_posix()


def read_bytes(path: Path, limit: int = MAX_BYTES) -> bytes:
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
        raise AuditError(f"{path.name} must be a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise AuditError(f"{path.name} exceeds the {limit}-byte limit")
    return data


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise AuditError("JSON input contains a duplicate key")
    return result


def parse_json(data: bytes | str, name: str):
    try:
        return json.loads(data, object_pairs_hook=_unique)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise AuditError(f"{name} is not valid JSON: {error}") from None


def read_json(path: Path):
    return parse_json(read_bytes(path), path.name)


def dumps(value) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as stream:
        stream.write(content)
    Path(stream.name).replace(path)


def write_json(path: Path, value) -> None:
    write_text(path, dumps(value))


def validate(value, definition: str) -> list[str]:
    schema = read_json(PACKAGE / "schemas" / "records-1.0.json")
    return _check(value, schema["$defs"][definition], schema, "$")


def _check(value, schema, root, path):
    """Check the JSON Schema keywords that records-1.0.json uses."""
    if "$ref" in schema:
        return _check(value, root["$defs"][schema["$ref"].removeprefix("#/$defs/")], root, path)
    if "const" in schema and value != schema["const"]:
        return [f"{path}: must be {schema['const']!r}"]
    if "enum" in schema and value not in schema["enum"]:
        return [f"{path}: must be one of {', '.join(map(str, schema['enum']))}"]
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(isinstance(value, TYPES[n]) and not (n == "integer" and isinstance(value, bool)) for n in names):
            return [f"{path}: expected {' or '.join(names)}"]
    errors = []
    if isinstance(value, str):
        if len(value.strip()) < schema.get("minLength", 0):
            errors.append(f"{path}: needs at least {schema['minLength']} characters")
        if len(value) > schema.get("maxLength", len(value)):
            errors.append(f"{path}: exceeds {schema['maxLength']} characters")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: does not match {schema['pattern']}")
    if isinstance(value, int) and value < schema.get("minimum", value):
        errors.append(f"{path}: below {schema['minimum']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{path}: needs at least {schema['minItems']} item(s)")
        for index, item in enumerate(value):
            errors += _check(item, schema.get("items", {}), root, f"{path}[{index}]")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        errors += [f"{path}: missing {key}" for key in schema.get("required", []) if key not in value]
        for key, item in value.items():
            if key in properties:
                errors += _check(item, properties[key], root, f"{path}.{key}")
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected field {key!r}")
    return errors
