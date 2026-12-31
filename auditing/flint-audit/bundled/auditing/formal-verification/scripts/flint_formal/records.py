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
MAX_MODEL_BYTES = 256 * 1024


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
            raise ValueError("model JSON contains a duplicate key")
        result[key] = value
    return result


def no_number(_raw):
    raise ValueError("model JSON permits integers and Boolean values for expressions")


def load_model(path):
    data = read_bytes(checked_path(path), MAX_MODEL_BYTES)
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_float=no_number, parse_constant=no_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("model must be bounded UTF-8 JSON") from None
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
        evidence_id = "formal-" + digest(canonical([locator, sha256, location, observation]))
        self.records[evidence_id] = {
            "schema_version": SCHEMA_VERSION, "evidence_id": evidence_id, "kind": kind,
            "source_locator": locator, "location": location, "sha256": sha256, "observation": observation,
            "retrieved_at": self.timestamp, "limitations": [limitation],
        }
        return evidence_id


def source_records(model, source_root, evidence):
    root = checked_path(source_root)
    if not root.is_dir():
        raise ValueError("source root must be a directory")
    cache, refs, inputs = {}, {}, []
    for prop in model.properties:
        source = prop.data["source"]
        path = source["path"]
        if path not in cache:
            data = read_bytes(model_relative(root, path), MAX_SOURCE_BYTES)
            try:
                decoded = data.decode("utf-8")
            except UnicodeError:
                raise ValueError("mapped source must be UTF-8 text") from None
            if "\0" in decoded:
                raise ValueError("mapped source must be UTF-8 text")
            normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
            count = normalized.count("\n") + bool(normalized and not normalized.endswith("\n"))
            slot = f"input:source:{len(cache) + 1}"
            sha = digest(data)
            cache[path] = count, slot, sha
            inputs.append({"locator": slot, "path": path, "sha256": sha})
        count, slot, sha = cache[path]
        if source["line_end"] > count:
            raise ValueError("source mapping extends beyond the supplied file")
        location = f"lines {source['line_start']}-{source['line_end']}"
        refs[prop.data["id"]] = evidence.add(
            slot, sha, location, "Read the supplied source mapping.", "source",
            "File and line range are verified. The model-to-source correspondence needs review.",
        )
    return refs, inputs


def verify_evidence(files, evidence):
    for file in files.values():
        for row in file.get("records", []):
            for ref in row.get("evidence_ids", []):
                if ref not in evidence.records:
                    raise ValueError("a result references missing evidence")


def write_bundle(parent, run_id, files, evidence, markdown):
    parent = checked_path(parent)
    parent.mkdir(parents=True, exist_ok=True)
    staged = Path(tempfile.mkdtemp(prefix=".formal-", dir=parent))
    target = parent / run_id
    try:
        if os.path.lexists(target):
            raise ValueError("run directory already exists")
        for name, doc in files.items():
            (staged / name).write_bytes(json_file(doc))
        with (staged / "evidence.jsonl").open("wb") as stream:
            for key in sorted(evidence.records):
                stream.write(canonical(evidence.records[key]) + b"\n")
        for name in ("proof-report.md", "report.md"):
            (staged / name).write_text(markdown, encoding="utf-8")
        staged.rename(target)
    finally:
        if staged.exists():
            shutil.rmtree(staged)
    return target
