#!/usr/bin/env python3
"""Review an authorized local inventory of cryptographic metadata."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from flint_crypto import SCHEMA_VERSION, VERSION
from flint_crypto.engine import Review
from flint_crypto.output import write
from flint_crypto.records import Evidence, checked_path, metadata, now
from flint_crypto.vectors import results


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    cli.add_argument("project", help="authorized input directory")
    cli.add_argument("--inventory", required=True, help="project-relative v1 cryptography metadata JSON")
    cli.add_argument("--output-dir", help="parent directory for a new review run")
    args = cli.parse_args(argv)
    try:
        root = checked_path(Path(args.project))
        if not root.is_dir():
            raise ValueError("project must be an existing directory")
        doc, input_digest = metadata(root, args.inventory)
        epoch = os.environ.get("SOURCE_DATE_EPOCH")
        if epoch is not None and not (epoch.isascii() and epoch.isdecimal() and len(epoch) <= 12):
            raise ValueError("invalid SOURCE_DATE_EPOCH")
        epoch = int(epoch) if epoch is not None else None
        started = now(epoch)
        book = Evidence(started, input_digest)
        review = Review(doc, book)
        documents = review.run()
        documents["vector-results.json"] = results(review, book)
        path = Path(args.output_dir) if args.output_dir else root / ".flint" / "runs"
        run, issues, failed = write(path, documents, book, input_digest, started, epoch)
    except ValueError as error:
        print(json.dumps({"status": "invalid-or-unavailable", "error": str(error)}), file=sys.stderr)
        return 2
    except (OSError, OverflowError, RecursionError):
        print(json.dumps({"status": "invalid-or-unavailable", "error": "could not complete the review"}), file=sys.stderr)
        return 2
    print(json.dumps({"schema_version": SCHEMA_VERSION, "status": "self-check-failed" if failed else "written",
                      "run_directory": str(run), "review_items": issues}, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
