#!/usr/bin/env python3
"""SwarmSec Audit helper CLI. Standard library only; Python 3.11+.

Run `python scripts/swarmsec.py <command> --help` for each command.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036 - friendly message instead of a SyntaxError
    sys.exit("swarmsec.py needs Python 3.11 or newer")

sys.path.insert(0, str(Path(__file__).resolve().parent))

from swarmsec_audit import adapters, artifacts, diffscan, quality, report, schema, solscan, workspace
from swarmsec_audit.localio import checked_path, read_json
from swarmsec_audit.redact import redact_obj, redact_text

KNOWN_ERRORS = (
    diffscan.DiffError,
    adapters.AdapterError,
    report.RenderError,
    FileNotFoundError,
    OSError,
    KeyError,
    TypeError,
    AttributeError,
    ValueError,
)


def _print_json(data) -> None:
    print(json.dumps(redact_obj(data), indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False))


def cmd_inventory(args) -> int:
    target = Path(args.path)
    if not target.exists():
        raise FileNotFoundError(f"{args.path} does not exist")
    inv = solscan.inventory(target, args.include_vendored)
    if args.out:
        workspace.write_json(Path(args.out), redact_obj(inv))
    if args.json:
        _print_json(inv)
    else:
        print(redact_text(solscan.format_text(inv)))
    return 0


def cmd_init(args) -> int:
    project = checked_path(Path(args.project))
    if not project.is_dir():
        raise NotADirectoryError(f"{args.project} is not a directory")
    target = Path(args.target)
    target_abs = checked_path(project / target)
    if not target_abs.exists():
        raise FileNotFoundError(f"target {args.target} does not exist under {project}")
    try:
        rel_target = target_abs.relative_to(project).as_posix() or "."
    except ValueError:
        raise ValueError(f"target {args.target} is outside {project}") from None
    inv = solscan.inventory(target_abs, args.include_vendored, project)
    run_dir = workspace.create_run(project, rel_target, args.mode, args.diff, inv["build"], {},
                                   Path(args.output_dir) if args.output_dir else None)
    workspace.write_json(run_dir / "inventory.json", inv)
    if inv["unresolved_imports"] or inv["skipped"] or not inv["files"]:
        run = workspace.load_run(run_dir)
        run["coverage_gaps"] += [f"unresolved import {u}" for u in inv["unresolved_imports"]]
        run["coverage_gaps"] += [f"not scanned: {s['path']} ({s['reason']})" for s in inv["skipped"]]
        if not inv["files"]:
            run["coverage_gaps"].append("No Solidity files were read in the selected scope.")
        workspace.write_json(run_dir / "run.json", run, replace=True)
    print(f"run directory: {run_dir.as_posix()}")
    print(redact_text(solscan.format_text(inv)))
    return 0


def cmd_validate(args) -> int:
    path = workspace.expand_latest(checked_path(Path(args.path)))
    if path.is_file():
        finding = read_json(path)
        run_dir = path.parent.parent if path.parent.name == "findings" else path.parent
        tool_runs = schema.load_tool_runs(run_dir) if (run_dir / "tool-runs").is_dir() else {}
        root = workspace.source_root(run_dir, Path(args.root) if args.root else None)
        errors, warnings = schema.validate_finding(finding, root, tool_runs)
        errors_by, warnings_by = ({path.name: errors} if errors else {}), ({path.name: warnings} if warnings else {})
        count = 1
    else:
        run_dir = workspace.resolve_run_dir(path)
        root = workspace.source_root(run_dir, Path(args.root) if args.root else None)
        errors_by, warnings_by = schema.validate_run(run_dir, root)
        count = len(list((run_dir / "findings").glob("*.json")))
    for name, errs in sorted(errors_by.items()):
        for e in errs:
            print(redact_text(f"ERROR {name}: {e}"))
    for name, warns in sorted(warnings_by.items()):
        for w in warns:
            print(redact_text(f"WARN  {name}: {w}"))
    print(f"{count} finding file(s) checked, {sum(map(len, errors_by.values()))} error(s)")
    return 1 if errors_by else 0


def cmd_render(args) -> int:
    run_dir = workspace.resolve_run_dir(Path(args.run_dir))
    md, js = report.render(run_dir, args.draft, Path(args.root) if args.root else None)
    data = read_json(js)
    print(f"wrote {md.as_posix()}")
    print(f"wrote {js.as_posix()}")
    print(data["summary"]["statement"])
    return 0


def cmd_diff(args) -> int:
    summary = diffscan.diff_summary(Path(args.root), args.range)
    if args.out:
        workspace.write_json(Path(args.out), summary)
    if args.json:
        _print_json(summary)
    else:
        print(redact_text(diffscan.format_text(summary)))
    return 0


def cmd_import(args) -> int:
    run_dir = workspace.resolve_run_dir(Path(args.run_dir))
    data = read_json(Path(args.file))
    summary = adapters.import_contractmap(data) if args.kind == "contractmap" else adapters.import_slither(data)
    hints_dir = checked_path(run_dir / "tool-hints")
    hints_dir.mkdir(exist_ok=True)
    workspace.write_json(hints_dir / f"{args.kind}.json", redact_obj(summary), replace=True)
    print(redact_text(adapters.format_hints(summary)))
    return 0


def cmd_bytecode(args) -> int:
    result = artifacts.compare_runtime(Path(args.artifact), Path(args.runtime_hex), args.contract)
    _print_json(result)
    return int(result["status"] != "exact-match")


def cmd_storage(args) -> int:
    result = artifacts.compare_storage(Path(args.before), Path(args.after), args.old_contract, args.new_contract)
    _print_json(result)
    return int(bool(result["changes"]))


def cmd_quality(args) -> int:
    result = quality.review_file(Path(args.report), Path(args.root))
    _print_json(result)
    return int(bool(result["errors"]))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="swarmsec.py", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("inventory", help="scan Solidity sources (lexical, read-only)")
    s.add_argument("path")
    s.add_argument("--json", action="store_true")
    s.add_argument("--include-vendored", action="store_true", help="also scan lib/ and node_modules/")
    s.add_argument("--out", help="write the JSON inventory to this file")
    s.set_defaults(func=cmd_inventory)

    s = sub.add_parser("init", help="create a run directory under <project>/.swarmsec-audit/runs/")
    s.add_argument("project")
    s.add_argument("--output-dir", help="explicit parent directory for the generated run")
    s.add_argument("--target", default=".", help="file or directory to audit, relative to the project")
    s.add_argument("--mode", default="audit", choices=workspace.MODES)
    s.add_argument("--diff", help="git range for diff-audit runs")
    s.add_argument("--include-vendored", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("validate", help="check findings against the schema and the source tree")
    s.add_argument("path", help="run directory, 'latest', or a single finding JSON file")
    s.add_argument("--root", help="project root used to check evidence locations")
    s.set_defaults(func=cmd_validate)

    s = sub.add_parser("render", help="write report.md and report.json for a run")
    s.add_argument("run_dir")
    s.add_argument("--root", help="authorized source root for custom run locations")
    s.add_argument("--draft", action="store_true", help="allow unverified candidates, clearly marked")
    s.set_defaults(func=cmd_render)

    s = sub.add_parser("diff", help="security summary of a git diff over .sol files")
    s.add_argument("range", nargs="?", help="A...B, A..B, a commit, or empty for uncommitted changes")
    s.add_argument("--root", default=".")
    s.add_argument("--json", action="store_true")
    s.add_argument("--out")
    s.set_defaults(func=cmd_diff)

    s = sub.add_parser("import", help="import optional tool output as hints")
    s.add_argument("run_dir")
    s.add_argument("kind", choices=["contractmap", "slither"])
    s.add_argument("file")
    s.set_defaults(func=cmd_import)

    s = sub.add_parser("bytecode-review", help="compare local deployed runtime bytes exactly")
    s.add_argument("artifact")
    s.add_argument("runtime_hex")
    s.add_argument("--contract", help="SOURCE:NAME for Solidity standard JSON output")
    s.set_defaults(func=cmd_bytecode)

    s = sub.add_parser("storage-layout", help="compare supplied compiler storage layouts")
    s.add_argument("before")
    s.add_argument("after")
    s.add_argument("--old-contract")
    s.add_argument("--new-contract")
    s.set_defaults(func=cmd_storage)

    s = sub.add_parser("audit-quality-review", help="check a v1 audit report against an authorized source root")
    s.add_argument("report")
    s.add_argument("--root", required=True)
    s.set_defaults(func=cmd_quality)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KNOWN_ERRORS as exc:
        print(redact_text(f"error: {exc}"), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
