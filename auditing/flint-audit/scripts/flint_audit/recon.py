"""Inventory the authorized scope and match it against registry signals. Reads files, never runs them."""

from __future__ import annotations

import os
import re
from fnmatch import fnmatchcase
from pathlib import Path

from .records import AuditError, digest, parse_json, read_bytes, relative

MAX_FILES = 20_000
MAX_FILE = 4 * 1024 * 1024
PRUNED = {".git", ".flint", ".swarmsec-audit", "node_modules", "vendor", "__pycache__", ".venv", "venv", ".terraform", ".next", "dist"}
# Dependency and output folders that are only recognizable next to their build file.
PRUNED_BESIDE = {"foundry.toml": {"lib", "out", "cache", "broadcast"}, "Move.toml": {"build"}, "Cargo.toml": {"target"}}


class Classifier:
    def __init__(self, registry):
        self.signals = [(f"{domain}.{name}", signal, re.compile(signal["content"]) if "content" in signal else None)
                        for domain, row in registry.specialists.items()
                        for name, signal in row["routing"]["signals"].items()]
        self.unsupported = {ext: row["label"] for row in registry.data["unsupported"] for ext in row["extensions"]}

    def match(self, name: str, data: bytes) -> list[str]:
        name = name.rsplit("/", 1)[-1]
        candidates = [row for row in self.signals
                      if name.lower().endswith(tuple(row[1].get("extensions", ())))
                      or any(fnmatchcase(name, pattern) for pattern in row[1].get("names", ()))]
        if not candidates:
            return []
        text = data.decode("utf-8", "replace")
        keys = None
        if any("json_keys" in signal for _, signal, _ in candidates):
            try:
                document = parse_json(text, name)
                keys = document.keys() if isinstance(document, dict) else set()
            except AuditError:
                keys = set()
        return [key for key, signal, pattern in candidates
                if (pattern is None or pattern.search(text))
                and ("json_keys" not in signal or any(set(group) <= set(keys) for group in signal["json_keys"]))
                and not set(signal.get("json_without", ())) & set(keys or ())]


def _within(path: str, scopes) -> bool:
    return any(scope == "." or path == scope or path.startswith(scope + "/") for scope in scopes)


def scan(project: Path, targets, excluded, classifier: Classifier, avoid: Path) -> dict:
    targets, excluded = [relative(t) for t in targets], [relative(e) for e in excluded]
    for target in targets:
        path = project / target
        if any(part.is_symlink() for part in (path, *path.parents) if part != project and project in part.parents):
            raise AuditError(f"target {target} passes through a symlink")
        if not path.exists():
            raise AuditError(f"target {target} does not exist in the project")
    files, skipped, unsupported = [], [], {}

    def add(path: Path, rel: str):
        if len(files) >= MAX_FILES:
            raise AuditError(f"scope has more than {MAX_FILES} files. Narrow it with --target or --exclude")
        if path.is_symlink() or not path.is_file():
            skipped.append({"path": rel, "reason": "symlink or special file"})
            return
        try:
            data = read_bytes(path, MAX_FILE)
        except (OSError, AuditError):
            skipped.append({"path": rel, "reason": "unreadable or larger than the 4 MiB limit"})
            return
        label = classifier.unsupported.get(path.suffix.lower())
        if label:
            unsupported.setdefault(label, []).append(rel)
        files.append({"path": rel, "sha256": digest(data), "size_bytes": len(data), "signals": classifier.match(rel, data)})

    seen = set()

    def visit(path: Path):
        rel = path.relative_to(project).as_posix()
        if rel not in seen and not _within(rel, excluded):
            seen.add(rel)
            add(path, rel)

    for target in targets:
        start = project / target
        if start.is_file():
            visit(start)
            continue
        for folder, folders, names in os.walk(start, followlinks=False):
            base = Path(folder)
            keep = []
            beside = set().union(*(PRUNED_BESIDE[n] for n in names if n in PRUNED_BESIDE))
            for child in sorted(folders):
                rel = (base / child).relative_to(project).as_posix()
                if _within(rel, excluded) or base / child == avoid:
                    continue
                if (base / child).is_symlink():
                    skipped.append({"path": rel, "reason": "symlinked directory"})
                elif child in PRUNED or child in beside:
                    if child != ".git":
                        skipped.append({"path": rel, "reason": "dependency, tool or build output directory"})
                    if child == "target" and (base / child / "idl").is_dir() and not (base / child / "idl").is_symlink():
                        for item in sorted((base / child / "idl").glob("*.json")):
                            visit(item)
                else:
                    keep.append(child)
            folders[:] = keep
            for name in sorted(names):
                visit(base / name)
    files.sort(key=lambda row: row["path"])
    return {"files": files, "skipped": sorted(skipped, key=lambda row: row["path"]),
            "unsupported": [{"label": k, "count": len(v), "examples": sorted(v)[:5]} for k, v in sorted(unsupported.items())],
            "tree_sha256": tree_digest(files), "supplied": []}


def tree_digest(files) -> str:
    return digest("".join(f"{row['sha256']}  {row['path']}\n" for row in files).encode())


def supplied(paths, classifier: Classifier, origin: str = "supplied") -> list[dict]:
    rows = []
    for value in paths:
        path = Path(value).resolve()
        data = read_bytes(path, MAX_FILE)
        signals = classifier.match(path.name, data)
        if not signals:
            raise AuditError(f"{path.name} does not match an artifact format that a specialist reads")
        rows.append({"path": str(path), "sha256": digest(data), "size_bytes": len(data), "signals": signals, "origin": origin})
    return rows


def git_commit(project: Path) -> str | None:
    """Resolve HEAD from ref files so no repository-configured Git command can run."""
    try:
        root = next(p for p in (project, *project.parents) if (p / ".git").exists())
        git = root / ".git"
        if git.is_file():
            git = (root / git.read_text(encoding="utf-8").removeprefix("gitdir:").strip()).resolve()
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref: "):
            ref = relative(head[5:])
            common = (git / (git / "commondir").read_text(encoding="utf-8").strip()).resolve() if (git / "commondir").is_file() else git
            if (common / ref).is_file():
                head = (common / ref).read_text(encoding="utf-8").strip()
            else:
                lines = (common / "packed-refs").read_text(encoding="utf-8").splitlines()
                head = next(line.split()[0] for line in lines if line.endswith(" " + ref))
        return head if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head) else None
    except (OSError, StopIteration, ValueError):
        return None
