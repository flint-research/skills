"""Audit run directories: <project>/.swarmsec-audit/runs/<run-id>/."""

from __future__ import annotations

import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from .gitlocal import local_git
from .localio import checked_path, read_json, write_json

MODES = ("audit", "defi-audit", "attack-surface", "invariants", "verify", "diff-audit")
RUNS = Path(".swarmsec-audit") / "runs"


def now() -> datetime:
    """Current time, or SOURCE_DATE_EPOCH when set so reports can be reproduced byte for byte."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    return datetime.fromtimestamp(int(epoch), UTC) if epoch else datetime.now(UTC)


def git(project_root: Path, *args: str) -> str | None:
    try:
        proc = local_git(project_root, *args, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def revision(project_root: Path) -> dict:
    commit = git(project_root, "rev-parse", "HEAD")
    if commit is None:
        return {"commit": None, "dirty": None}
    return {"commit": commit, "dirty": None}


def create_run(project_root: Path, target: str, mode: str, diff_range: str | None, build: dict, tools: dict, output: Path | None = None) -> Path:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    runs = checked_path(output if output is not None else project_root / RUNS)
    runs.mkdir(parents=True, exist_ok=True)
    run_id = now().strftime("%Y%m%dT%H%M%SZ")
    for suffix in range(1, 10001):
        run_dir = runs / (run_id if suffix == 1 else f"{run_id}-{suffix}")
        try:
            run_dir.mkdir()
        except FileExistsError:
            continue
        break
    else:
        raise ValueError("run directory limit reached")
    (run_dir / "findings").mkdir()
    (run_dir / "tool-runs").mkdir()
    run = {
        "schema_version": "1.0",
        "run_id": run_dir.name,
        "created_at": now().isoformat(timespec="seconds"),
        "project_root": project_root.resolve().as_posix(),
        "target": target,
        "mode": mode,
        "diff_range": diff_range,
        "revision": revision(project_root),
        "build": {"system": build.get("system"), "compiler": build.get("compiler"), "status": "not-attempted"},
        "tools": tools,
        "scope": {"included": [target], "excluded": []},
        "coverage_gaps": [],
        "limitations": [],
    }
    write_json(run_dir / "run.json", run)
    return run_dir


def resolve_run_dir(path: Path) -> Path:
    """Accept a run directory, the runs/ folder, a project root, or a path ending in 'latest'."""
    path = checked_path(path)
    if (path / "run.json").is_file():
        return path
    if path.name == "latest":
        path = path.parent
    for candidate in (path, path / RUNS):
        if candidate.is_dir():
            runs = sorted(p for p in candidate.iterdir() if not p.is_symlink() and (p / "run.json").is_file())
            if runs:
                return max(runs, key=lambda p: (p.name.split("-")[0],
                           int(p.name.rsplit("-", 1)[-1]) if p.name.rsplit("-", 1)[-1].isdigit() else 1))
    raise FileNotFoundError(f"no audit run found at {path}")


def expand_latest(path: Path) -> Path:
    """Replace a 'latest' path segment, e.g. runs/latest/findings/SWARM-001.json, with the newest run."""
    parts = path.parts
    if path.exists() or "latest" not in parts:
        return path
    i = parts.index("latest")
    return resolve_run_dir(Path(*parts[: i + 1])).joinpath(*parts[i + 1 :])


def load_run(run_dir: Path) -> dict:
    return read_json(run_dir / "run.json")


def source_root(run_dir: Path, explicit: Path | None = None) -> Path:
    if explicit is not None:
        root = checked_path(explicit)
    elif run_dir.parent.name == "runs" and run_dir.parent.parent.name == ".swarmsec-audit":
        root = run_dir.parent.parent.parent
    else:
        raise ValueError("provide --root for runs stored outside the project run directory")
    if not root.is_dir():
        raise ValueError("source root must be a directory")
    return root
