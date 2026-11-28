#!/usr/bin/env python3
"""Review declared processing metadata and aggregate synthetic sample structure offline."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from flint_privacy import SCHEMA_VERSION, VERSION
from flint_privacy.engine import Review
from flint_privacy.output import write
from flint_privacy.records import Evidence, checked_path, metadata, now, samples


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    cli.add_argument("project", help="authorized input directory")
    cli.add_argument("--inventory", required=True, help="project-relative v1 metadata JSON")
    cli.add_argument("--samples", help="project-relative synthetic or redacted sample batches JSON")
    cli.add_argument("--output-dir", help="parent directory for a new review run")
    args = cli.parse_args(argv)
    try:
        root = checked_path(Path(args.project))
        if not root.is_dir():
            raise ValueError("project must be an existing directory")
        doc, inventory_hash = metadata(root, args.inventory)
        epoch = os.environ.get("SOURCE_DATE_EPOCH")
        if epoch is not None and not (epoch.isascii() and epoch.isdecimal() and len(epoch) <= 12):
            raise ValueError("invalid SOURCE_DATE_EPOCH")
        epoch = int(epoch) if epoch is not None else None
        started = now(epoch)
        book = Evidence(started, inventory_hash)
        review = Review(doc, book)
        summaries = samples(root, args.samples, review.entries["datasets"], book) if args.samples else []
        documents = review.run(summaries)
        destination = write(Path(args.output_dir) if args.output_dir else root / ".flint" / "runs",
                            documents, book, inventory_hash, bool(args.samples), started, epoch)
    except ValueError as error:
        print(json.dumps({"status": "invalid-or-unavailable", "error": str(error)}), file=sys.stderr)
        return 2
    except (OSError, RecursionError, OverflowError):
        print(json.dumps({"status": "invalid-or-unavailable", "error": "could not complete the review"}), file=sys.stderr)
        return 2
    print(json.dumps({"schema_version": SCHEMA_VERSION, "status": "written",
                      "run_directory": str(destination),
                      "review_items": len(documents["controls-checklist.json"]["controls"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
