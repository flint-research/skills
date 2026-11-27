"""Bounded input snapshots and evidence records for standalone operation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MAX_FILE = 2 * 1024 * 1024
MAX_SOURCE = 512 * 1024
MAX_TOTAL = 24 * 1024 * 1024
MAX_FILES = 256
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
SAFE_LABEL = re.compile(r"[A-Za-z0-9_.+ -]{1,96}")
LANGUAGES = {".tact": "tact", ".tolk": "tolk", ".fc": "func", ".func": "func"}
EXCLUDED = {".git", ".flint", ".cargo", "target", "node_modules", "vendor", "__pycache__"}
SECRET = re.compile(
    r"(https?://[^/\s@]+@)|([?&](?:token|api[-_]?key|password|secret)=\S+)|"
    r"(\b(?:token|api[-_]?key|password|secret|private[-_]?key|mnemonic)\s*[:=]\s*\S+)|"
    r"(\bBearer\s+\S+)|"
    r"(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)


def redact(value: str) -> str:
    return SECRET.sub("[redacted]", value)


def clean_text(value, label, limit=2000) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{label} must be a nonempty string of at most {limit} characters")
    return redact(value.strip())


def identifier(value, label="name") -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError(f"{label} is not a supported identifier")
    return value


def label(value, field="label") -> str:
    if not isinstance(value, str) or not SAFE_LABEL.fullmatch(value):
        raise ValueError(f"{field} has an unsupported format")
    return value


def object_value(value, field="value") -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return value


def array(value, field="value", limit=4096) -> list:
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"{field} must be an array with at most {limit} entries")
    return value


def unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("input contains a duplicate JSON key")
        result[key] = value
    return result


def finite(_value):
    raise ValueError("input contains a nonfinite number")


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def json_text(value) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def checked_path(path: Path) -> Path:
    if ".." in path.parts:
        raise ValueError("parent traversal is not allowed")
    path = path.absolute()
    if any(p.is_symlink() for p in (*reversed(path.parents), path)):
        raise ValueError("symlink paths are not allowed")
    return path


def project_path(value: str) -> PurePosixPath:
    if (not isinstance(value, str) or len(value) > 512 or not value or "\\" in value or ":" in value
            or any(ord(c) < 32 for c in value)):
        raise ValueError("use a project-relative POSIX path")
    p = PurePosixPath(value)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError("use a project-relative POSIX path without traversal")
    return p


@dataclass(frozen=True)
class File:
    path: str
    sha256: str
    size_bytes: int
    text: str

    def json(self) -> dict:
        try:
            return object_value(json.loads(self.text, object_pairs_hook=unique_pairs, parse_constant=finite), self.path)
        except (RecursionError, OverflowError):
            raise ValueError("JSON input exceeds the nesting limit") from None


class Inputs:
    def __init__(self, root: Path):
        self.root = checked_path(root)
        if not self.root.is_dir():
            raise ValueError("project root must be an existing directory")
        self.files: dict[str, File] = {}
        self.total = 0

    def read(self, relative: str, limit: int = MAX_FILE) -> File:
        rel = project_path(relative).as_posix()
        if rel in self.files:
            cached = self.files[rel]
            if cached.size_bytes > limit:
                raise ValueError("input exceeds the size limit")
            return cached
        path = checked_path(self.root / rel)
        if not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("input must be a regular file")
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit or self.total + len(data) > MAX_TOTAL or len(self.files) >= MAX_FILES + 8:
            raise ValueError("input exceeds the audit size limit")
        file = File(rel, digest(data), len(data), data.decode("utf-8"))
        self.total += len(data)
        self.files[rel] = file
        return file

    def source_files(self, selected: list[str]) -> tuple[list[File], list[str]]:
        paths: set[str] = set()
        gaps: set[str] = set()

        def add(path):
            paths.add(path.relative_to(self.root).as_posix())
            if len(paths) > MAX_FILES:
                raise ValueError("too many TON source files. Narrow --source to the program's source directory")

        visited = 0
        for location in selected:
            path = checked_path(self.root / project_path(location))
            if path.is_file() and path.suffix.lower() in LANGUAGES:
                add(path)
            elif path.is_dir():
                for folder, dirs, files in os.walk(path, followlinks=False):
                    visited += len(dirs) + len(files) + 1
                    if visited > 25_000:
                        raise ValueError("directory walk limit reached. Narrow --source")
                    base = Path(folder)
                    keep = []
                    for directory in sorted(dirs):
                        if directory in EXCLUDED or directory in {"build", "dist", "out"} or directory.startswith("."):
                            continue
                        if (base / directory).is_symlink():
                            gaps.add("Skipped symlinked source directories.")
                        else:
                            keep.append(directory)
                    dirs[:] = keep
                    for name in files:
                        candidate = base / name
                        if candidate.suffix.lower() not in LANGUAGES:
                            continue
                        if candidate.is_symlink() or not candidate.is_file():
                            gaps.add("Skipped nonregular or symlinked TON source files.")
                        else:
                            add(candidate)
            else:
                raise ValueError("--source must name an existing TON source file or directory")
        return [self.read(p, MAX_SOURCE) for p in sorted(paths)], sorted(gaps)


class Evidence:
    def __init__(self, captured_at: str):
        self.captured_at = captured_at
        self.rows: dict[str, dict] = {}

    def add(self, file: File, kind: str, location: dict, observation: str, limitations=()) -> str:
        key = digest(canonical([file.path, file.sha256, kind, location, observation]))
        evidence_id = "ton-" + key
        if evidence_id not in self.rows and len(self.rows) >= 8000:
            raise ValueError("evidence limit reached. Narrow the program scope")
        self.rows[evidence_id] = {
            "schema_version": "1.0", "evidence_id": evidence_id, "kind": kind,
            "source_locator": file.path, "location": location, "sha256": file.sha256,
            "observation": observation, "limitations": list(limitations), "retrieved_at": self.captured_at,
        }
        return evidence_id

    def span(self, file: File, start: int, end: int, observation: str) -> str:
        return self.add(file, "source", {"file": file.path, "start_line": start, "end_line": end}, observation,
                        ["Lexical source evidence. Confirm generated code and TVM behavior separately."])
