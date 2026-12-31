"""Bounded local reads and writes for audit artifacts."""

from __future__ import annotations

import json
import os
import stat
import tempfile
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024


def checked_path(path: Path) -> Path:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise ValueError("parent traversal is not allowed")
    for component in (*reversed(absolute.parents), absolute):
        if component.is_symlink():
            raise ValueError("symlink paths are not allowed")
    return absolute


def read_bytes(path: Path, limit: int = MAX_BYTES) -> bytes:
    path = checked_path(path)
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("input must be a regular file")
    with path.open("rb") as stream:
        result = stream.read(limit + 1)
    if len(result) > limit:
        raise ValueError(f"input exceeds the {limit}-byte limit")
    return result


def read_text(path: Path, limit: int = MAX_BYTES) -> str:
    return read_bytes(path, limit).decode("utf-8")


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("JSON input contains a duplicate key")
        result[key] = value
    return result


def _invalid_constant(_value):
    raise ValueError("nonfinite JSON number")


def read_json(path: Path) -> dict:
    try:
        obj = json.loads(read_text(path), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    except RecursionError:
        raise ValueError("JSON input exceeds the nesting limit") from None
    if not isinstance(obj, dict):
        raise ValueError("expected an object at the JSON root")
    return obj


def write_text(path: Path, content: str, *, replace: bool = False) -> None:
    path = checked_path(path)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                     dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.close()
            if replace:
                temporary.replace(path)
            else:
                os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def write_json(path: Path, data, *, replace: bool = False) -> None:
    write_text(path, json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n",
               replace=replace)
