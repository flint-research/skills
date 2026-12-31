#!/usr/bin/env python3
"""Review an authorized local OpenAPI or GraphQL contract and optional control metadata."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from flint_api import SCHEMA_VERSION, VERSION
from flint_api.contracts import Contract
from flint_api.engine import Review, policies
from flint_api.output import write
from flint_api.records import Evidence, checked_path, now, policy, read, relative
from flint_api.source import Sources


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    cli.add_argument("project", help="authorized project directory")
    cli.add_argument("--contract", required=True, help="project-relative local contract JSON")
    cli.add_argument("--format", choices=("openapi", "graphql"), default="openapi")
    cli.add_argument("--policy", help="project-relative v1 control declarations")
    cli.add_argument("--source", action="append", default=[], help="project-relative Python FastAPI source, repeatable")
    cli.add_argument("--output-dir", help="parent directory for a new run")
    args = cli.parse_args(argv)
    try:
        root = checked_path(Path(args.project))
        if not root.is_dir():
            raise ValueError("project must be an existing directory")
        if args.format == "graphql" and args.source:
            raise ValueError("FastAPI source discovery requires OpenAPI mode. Use policy citations for GraphQL source.")
        epoch = os.environ.get("SOURCE_DATE_EPOCH")
        if epoch is not None and not (epoch.isascii() and epoch.isdecimal() and len(epoch) <= 12):
            raise ValueError("invalid SOURCE_DATE_EPOCH")
        epoch = int(epoch) if epoch is not None else None
        started = now(epoch)
        book = Evidence(started)
        doc, sha = read(relative(root, args.contract))
        contract = Contract(doc, sha, book)
        (contract.openapi if args.format == "openapi" else contract.graphql)()
        inputs = [{"source_locator": "input:contract", "sha256": sha}]
        sources = Sources(root, book)
        for filename in sorted(set(args.source)):
            sources.scan(filename)
        declarations = {}
        if args.policy:
            doc, policy_sha = policy(root, args.policy)
            declarations = policies(doc, policy_sha, book, sources)
            inputs.append({"source_locator": "input:policy", "sha256": policy_sha})
        else:
            contract.gaps.add("No policy declarations supplied. Handler controls require separate review.")
        for name, (_, source_sha, _) in sorted(sources.loaded.items()):
            inputs.append({"source_locator": f"input:source:{name}", "sha256": source_sha})
        data = Review(contract, sources, declarations).run()
        parent = Path(args.output_dir) if args.output_dir else root / ".flint" / "runs"
        destination = write(parent, data, book, started, epoch, inputs, contract.gaps | sources.gaps)
    except ValueError as exc:
        print(json.dumps({"status": "invalid-or-unavailable", "error": str(exc)}), file=sys.stderr)
        return 2
    except (OSError, OverflowError, RecursionError):
        print(json.dumps({"status": "invalid-or-unavailable", "error": "could not complete the review"}), file=sys.stderr)
        return 2
    print(json.dumps({"schema_version": SCHEMA_VERSION, "status": "written", "run_directory": str(destination),
                      "review_items": len(data["findings.json"]["findings"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
