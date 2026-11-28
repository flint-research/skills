"""Bounded local reads and evidence records for cloud review."""

from __future__ import annotations

import hashlib
import json
import math
import stat
from datetime import UTC, datetime
from pathlib import Path

from . import SCHEMA_VERSION

MAX_BYTES = 2 * 1024 * 1024


def checked_path(path: Path) -> Path:
    if ".." in path.parts:
        raise ValueError("parent traversal is not allowed")
    path = path.absolute()
    if any(part.is_symlink() for part in (*reversed(path.parents), path)):
        raise ValueError("symlink paths are not allowed")
    return path


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("input contains a duplicate JSON key")
        result[key] = value
    return result


def invalid_number(_value):
    raise ValueError("input contains a nonfinite number")


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        invalid_number(value)
    return number


def read_bytes(path: Path):
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("input must be a regular file")
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except OSError:
        raise ValueError("input could not be read") from None
    if len(data) > MAX_BYTES:
        raise ValueError("input exceeds the two MiB limit")
    return data


def read(path: Path):
    data = read_bytes(path)
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number,
                         parse_float=finite_float)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("input must be valid bounded UTF-8 JSON") from None
    return obj, digest(data)


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now(epoch=None):
    current = datetime.fromtimestamp(epoch, UTC) if epoch is not None else datetime.now(UTC)
    return current.isoformat(timespec="seconds")


class Evidence:
    def __init__(self, timestamp):
        self.timestamp = timestamp
        self.records = {}

    def add(self, locator, sha256, location, observation, kind="artifact"):
        ref = "cloud-" + digest(canonical([locator, sha256, location, observation]))
        if ref not in self.records and len(self.records) >= 12000:
            raise ValueError("evidence limit reached. Narrow the operation scope")
        self.records[ref] = {
            "schema_version": SCHEMA_VERSION, "evidence_id": ref, "kind": kind,
            "source_locator": locator, "location": location, "sha256": sha256,
            "observation": observation, "retrieved_at": self.timestamp,
            "limitations": ["Supplied declaration. Effective controls are unverified."],
        }
        return ref
