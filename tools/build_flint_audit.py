#!/usr/bin/env python3
"""Generate auditing/flint-audit/bundled from the canonical specialist packages, or check that it is current.

    python3 tools/build_flint_audit.py          rebuild the bundle
    python3 tools/build_flint_audit.py --check  verify the bundle, registry, links, catalogs and skill names
"""

from __future__ import annotations

import argparse
import filecmp
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = "flint-audit"
BLOB = "https://github.com/flint-research/skills/blob/main/"
SKIP_DIRS = {"__pycache__", ".flint", ".swarmsec-audit", ".claude-plugin", "local-audit-runs", "local-review-runs"}
LINK = re.compile(r"(\]\()([^)\s]+)(\))")


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def specialists(root: Path) -> list[dict]:
    plugins = {row["id"]: row for row in load(root / "docs/capability-registry.json")["plugins"]}
    missing = [name for name in plugins[PLUGIN]["dependencies"] if name not in plugins]
    if missing:
        raise SystemExit(f"missing dependency: {', '.join(missing)}")
    return [plugins[name] for name in plugins[PLUGIN]["dependencies"]]


def package_files(package: Path):
    """Yield runtime files. Host manifests stay out so no host treats a bundled specialist as its own plugin."""
    for folder, folders, names in os.walk(package):
        folders[:] = sorted(d for d in folders if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            if path == package / "plugin.json" or path.suffix == ".pyc":
                continue
            if path.is_symlink():
                raise SystemExit(f"symlink in specialist package: {path}")
            yield path


def external_links(text: str, path: Path, package: Path, root: Path) -> str:
    """Point links that leave the package at the public repository, since those files are not bundled."""
    def replace(match):
        target, _, anchor = match[2].partition("#")
        if not target or re.match(r"[a-z]+:", target):
            return match[0]
        resolved = Path(os.path.normpath(path.parent / target))
        if resolved.is_relative_to(package):
            return match[0]
        url = BLOB + resolved.relative_to(root).as_posix() + (f"#{anchor}" if anchor else "")
        return match[1] + url + match[3]
    return LINK.sub(replace, text)


def build(root: Path, out: Path) -> None:
    files, versions = {}, {}

    def write(rel: str, data: bytes):
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        files[rel] = hashlib.sha256(data).hexdigest()

    write("capability-registry.json", (root / "docs/capability-registry.json").read_bytes())
    for row in specialists(root):
        package = root / row["path"]
        versions[row["package_name"]] = load(package / "plugin.json")["version"]
        for path in package_files(package):
            data = path.read_bytes()
            if path.suffix == ".md":
                data = external_links(data.decode("utf-8"), path, package, root).encode("utf-8")
            write(path.relative_to(root).as_posix(), data)
    manifest = {"schema_version": "1.0", "generated_by": "tools/build_flint_audit.py", "packages": versions, "files": files}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def tree(path: Path) -> dict[str, Path]:
    return {p.relative_to(path).as_posix(): p for p in path.rglob("*") if p.is_file() and "__pycache__" not in p.parts}


def stale_bundle(root: Path, bundle: Path) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        build(root, Path(tmp))
        fresh, current = tree(Path(tmp)), tree(bundle)
        problems = [f"stale bundle, missing {name}" for name in sorted(fresh.keys() - current.keys())]
        problems += [f"stale bundle, unexpected {name}" for name in sorted(current.keys() - fresh.keys())]
        return problems + [f"stale bundle, different {name}" for name in sorted(fresh.keys() & current.keys())
                           if not filecmp.cmp(fresh[name], current[name], shallow=False)]


def broken_links(package: Path) -> list[str]:
    """Every relative link in a skill, reference or bundled file must resolve inside the installed package."""
    problems = []
    for path in sorted(package.rglob("*.md")):
        for match in LINK.finditer(path.read_text(encoding="utf-8")):
            target = match[2].partition("#")[0]
            if not target or re.match(r"[a-z]+:", target):
                continue
            resolved = Path(os.path.normpath(path.parent / target))
            if not resolved.is_relative_to(package) or not resolved.exists():
                problems.append(f"broken link in {path.relative_to(package)}: {match[2]}")
    return problems


def frontmatter(path: Path) -> dict[str, str]:
    block = path.read_text(encoding="utf-8").split("---\n")[1]
    return dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)


def registry_drift(root: Path) -> list[str]:
    problems, names = [], []
    registry = load(root / "docs/capability-registry.json")
    for row in registry["plugins"]:
        package = root / row["path"]
        if not (package / "plugin.json").is_file():
            problems.append(f"missing dependency: {row['path']} has no plugin.json")
            continue
        portable, claude = load(package / "plugin.json"), load(package / ".claude-plugin/plugin.json")
        portable.pop("$schema", None)
        if portable != claude:
            problems.append(f"{row['path']} host manifests differ")
        if portable["name"] != row["package_name"]:
            problems.append(f"registry drift: {row['id']} package_name is not {portable['name']}")
        listed = {c["skill"] for c in row["capabilities"]}
        actual = {p.relative_to(root).as_posix() for p in (package / "skills").glob("*/SKILL.md")}
        problems += [f"registry drift: {name} is not registered" for name in sorted(actual - listed)]
        problems += [f"registry drift: {name} does not exist" for name in sorted(listed - actual)]
        for capability in row["capabilities"]:
            if capability["skill"] not in actual:
                continue
            meta = frontmatter(root / capability["skill"])
            names.append(meta["name"])
            if meta["name"] != Path(capability["skill"]).parent.name or capability["id"].split(".")[1] != meta["name"]:
                problems.append(f"registry drift: {capability['id']} does not match skill name {meta['name']}")
            if meta["description"] != capability["routing_description"]:
                problems.append(f"registry drift: {capability['id']} description differs from its skill")
    ids = [c["id"] for row in registry["plugins"] for c in row["capabilities"]]
    problems += [f"duplicate capability ID {name}" for name, count in Counter(ids).items() if count > 1]
    return problems + [f"duplicate skill name {name}" for name, count in Counter(names).items() if count > 1]


def catalog_conflicts(root: Path) -> list[str]:
    problems = []
    expected = {row["package_name"]: "./" + row["path"] for row in load(root / "docs/capability-registry.json")["plugins"]}
    for catalog in (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json"):
        rows = load(root / catalog)["plugins"]
        names = Counter(row["name"] for row in rows)
        problems += [f"{catalog} lists {name} {count} times" for name, count in names.items() if count > 1]
        listed = {row["name"]: row["source"] if isinstance(row["source"], str) else row["source"]["path"] for row in rows}
        problems += [f"{catalog} does not match the registry for {name}" for name in sorted(expected.keys() | listed.keys())
                     if expected.get(name) != listed.get(name)]
    return problems


def check(root: Path) -> list[str]:
    package = root / "auditing" / PLUGIN
    problems = registry_drift(root) + catalog_conflicts(root)
    if any(p.startswith("missing dependency") for p in problems):
        return problems
    return problems + stale_bundle(root, package / "bundled") + broken_links(package)


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--check", action="store_true", help="report problems without writing files")
    args = cli.parse_args()
    bundle = ROOT / "auditing" / PLUGIN / "bundled"
    if not args.check:
        with tempfile.TemporaryDirectory(dir=bundle.parent) as tmp:
            build(ROOT, Path(tmp) / "bundled")
            shutil.rmtree(bundle, ignore_errors=True)
            (Path(tmp) / "bundled").rename(bundle)
        print(f"wrote {len(tree(bundle))} files to {bundle.relative_to(ROOT)}")
    problems = check(ROOT)
    for problem in problems:
        print(problem, file=sys.stderr)
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
