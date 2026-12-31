"""Check the installed package, its bundle and other cached plugins."""

from __future__ import annotations

import importlib.util
import re
import sys

from . import BUNDLE, PACKAGE, PLUGIN_ID
from .records import AuditError, digest, read_bytes, read_json, relative
from .registry import Registry


def bundle_problems() -> list[str]:
    manifest = read_json(BUNDLE / "manifest.json")
    expected = {relative(name): sha for name, sha in manifest["files"].items()}
    actual = {p.relative_to(BUNDLE).as_posix() for p in BUNDLE.rglob("*")
              if p.is_file() and "__pycache__" not in p.parts and p != BUNDLE / "manifest.json"}
    problems = [f"missing bundled file: {name}" for name in sorted(expected.keys() - actual)]
    problems += [f"unexpected bundled file: {name}" for name in sorted(actual - expected.keys())]
    problems += [f"modified bundled file: {name}" for name in sorted(actual & expected.keys())
                 if digest(read_bytes(BUNDLE / name)) != expected[name]]
    return problems


def installed() -> dict[str, list[str]]:
    """Find plugins cached beside this one. Claude Code and Codex use <cache>/<catalog>/<plugin>/<version>."""
    found: dict[str, list[str]] = {}
    cache = PACKAGE.parents[2]
    if PACKAGE.parent.name != PLUGIN_ID or cache.name != "cache":
        return found
    for path in cache.glob("*/*/*/.claude-plugin/plugin.json"):
        try:
            name = read_json(path)["name"]
        except (AuditError, OSError, KeyError, TypeError):
            continue
        if name != PLUGIN_ID or path.parents[1] != PACKAGE:
            found.setdefault(name, []).append(path.parents[3].name)
    return found


def diagnose() -> dict:
    errors, notes = [], []
    if sys.version_info < (3, 11):
        errors.append("Python 3.11 or later is required")
    try:
        errors += bundle_problems()
        registry = Registry()
        for row in registry.specialists.values():
            for rel in (f"{row['path']}/{row['routing']['helper']}", *(c["skill"] for c in row["capabilities"])):
                if not (BUNDLE / rel).is_file():
                    errors.append(f"missing specialist resource: {rel}")
        names = {row["package_name"] for row in registry.specialists.values()}
    except (AuditError, OSError, KeyError, re.error) as error:
        return {"status": "error", "errors": [*errors, str(error)], "notes": notes}
    for name, catalogs in sorted(installed().items()):
        if name == PLUGIN_ID and any(c != PACKAGE.parents[1].name for c in catalogs):
            errors.append(f"flint-audit is also cached from {', '.join(sorted(set(catalogs)))}. Remove one copy")
        elif name in names and len(set(catalogs)) > 1:
            errors.append(f"{name} is cached from several catalogs ({', '.join(sorted(set(catalogs)))}). Remove the older copy")
        elif name in names:
            notes.append(f"{name} is also installed standalone. Both work, and flint-audit uses its own bundled copy")
    if importlib.util.find_spec("z3") is None:
        notes.append("Z3 is not installed. Formal Verification can still enumerate bounded models")
    return {"status": "error" if errors else "ok", "errors": errors, "notes": notes}
