"""Read scoped inputs and write evidence bundles."""

import hashlib
import json
import os
import shutil
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from . import SCHEMA_VERSION

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_MODEL_BYTES = 512 * 1024


def checked_path(path):
    if ".." in path.parts:
        raise ValueError("parent traversal is not allowed")
    absolute = path.absolute()
    if any(part.is_symlink() for part in (*reversed(absolute.parents), absolute)):
        raise ValueError("symlink paths are not allowed")
    return absolute


def model_relative(root, value):
    posix = PurePosixPath(value)
    if (not posix.parts or posix.is_absolute() or ".." in posix.parts or "\\" in value or ":" in value
            or any(ord(char) < 32 for char in value) or str(posix) != value
            or any(part.endswith((".", " ")) for part in posix.parts)):
        raise ValueError("source paths must be normalized project-relative POSIX paths")
    return checked_path(root / Path(*posix.parts))


def read_bytes(path, limit):
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("input must be a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds its byte limit")
    return data


def pairs(values):
    result = {}
    for key, value in values:
        if key in result:
            raise ValueError("design JSON contains a duplicate key")
        result[key] = value
    return result


def no_number(_raw):
    raise ValueError("design JSON does not accept noninteger numbers")


def load_model(path):
    data = read_bytes(checked_path(path), MAX_MODEL_BYTES)
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_float=no_number, parse_constant=no_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("design must be bounded UTF-8 JSON") from None
    return obj, digest(data)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def json_file(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, indent=2) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def now(epoch):
    current = datetime.fromtimestamp(epoch, UTC) if epoch is not None else datetime.now(UTC)
    return current.isoformat(timespec="seconds")


class Evidence:
    def __init__(self, timestamp):
        self.timestamp = timestamp
        self.records = {}

    def add(self, locator, sha256, location, observation, kind, limitation):
        evidence_id = "architecture-" + digest(canonical([locator, sha256, location, observation]))
        self.records[evidence_id] = {
            "schema_version": SCHEMA_VERSION, "evidence_id": evidence_id, "kind": kind,
            "source_locator": locator, "location": location, "sha256": sha256, "observation": observation,
            "retrieved_at": self.timestamp, "limitations": [limitation],
        }
        return evidence_id


def verify_evidence(files, evidence):
    pending = list(files.values())
    while pending:
        value = pending.pop()
        if isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, dict):
            refs = value.get("evidence_ids", [])
            if len(refs) != len(set(refs)) or any(ref not in evidence.records for ref in refs):
                raise ValueError("a result references duplicate or missing evidence")
            pending.extend(value.values())


def write_bundle(parent, run_id, files, evidence, markdown):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    staged = Path(tempfile.mkdtemp(prefix=".architecture-", dir=parent))
    target = parent / run_id
    try:
        if os.path.lexists(target):
            raise ValueError("run directory already exists")
        for name, doc in files.items():
            (staged / name).write_bytes(json_file(doc))
        with (staged / "evidence.jsonl").open("wb") as stream:
            for key in sorted(evidence.records):
                stream.write(canonical(evidence.records[key]) + b"\n")
        for name, content in markdown.items():
            (staged / name).write_text(content, encoding="utf-8")
        staged.rename(target)
    finally:
        if staged.exists():
            shutil.rmtree(staged)
    return target
