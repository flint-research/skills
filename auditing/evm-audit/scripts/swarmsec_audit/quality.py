"""Check report structure, cited source, scope and publication status."""

from __future__ import annotations

from collections import Counter
from pathlib import Path, PurePosixPath

from .localio import checked_path, read_json
from .schema import PUBLISHED, load_schema, resolve_in_root, validate, validate_finding


def scope_errors(finding: dict, scope: dict, root: Path) -> list[str]:
    def valid_paths(paths):
        return [PurePosixPath(path.replace("\\", "/")) for path in paths if resolve_in_root(root, path) is not None]

    def covers(parent, child):
        return child == parent or parent in child.parents

    includes = valid_paths(scope["included"])
    excludes = valid_paths([entry["path"] for entry in scope["excluded"]])
    citations = [entry["file"] for entry in finding["affected_components"]]
    citations += [entry["location"]["file"] for entry in finding["evidence"] if "location" in entry]
    errors = []
    for citation in set(citations):
        child = PurePosixPath(citation.replace("\\", "/"))
        if not any(covers(parent, child) for parent in includes) or any(covers(parent, child) for parent in excludes):
            errors.append("a cited file is outside the declared review scope")
    return sorted(errors)


def review(data: dict, root: Path) -> dict:
    root = checked_path(root)
    if not root.is_dir():
        raise ValueError("source root must be a directory")
    errors = validate(data, load_schema("report.schema.json"))
    warnings = []
    counts = Counter()
    if not errors:
        tools = {tool["id"]: tool for tool in data["tool_runs"]}
        if len(tools) != len(data["tool_runs"]):
            errors.append("duplicate tool run ID")
        ids = [f["id"] for key in ("findings", "candidates", "unresolved", "dismissed") for f in data[key]]
        if len(set(ids)) != len(ids):
            errors.append("duplicate finding ID")
        work = (("findings", PUBLISHED), ("candidates", {"candidate"}), ("unresolved", {"unresolved"}))
        possible_duplicates = Counter()
        for key, statuses in work:
            for finding in data[key]:
                prefix = f'{finding["id"]}: '
                if finding["status"] not in statuses:
                    errors.append(prefix + "status does not match its report section")
                found_errors, found_warnings = validate_finding(finding, root, tools)
                errors.extend(prefix + error for error in found_errors + scope_errors(finding, data["scope"], root))
                warnings.extend(prefix + warning for warning in found_warnings)
                if key == "findings":
                    counts[finding["severity"]] += 1
                    locations = tuple(sorted((c["file"], c["contract"], c["function"] or "")
                                             for c in finding["affected_components"]))
                    possible_duplicates[(finding["category"], locations)] += 1
        if any(number > 1 for number in possible_duplicates.values()):
            warnings.append("Multiple findings share a category and component set. Review them for overlap.")
        if any(counts[severity] != count for severity, count in data["summary"]["counts"].items()):
            errors.append("summary counts disagree with the published findings")
    return {
        "schema_version": "1.0",
        "status": "issues-found" if errors else "structural-checks-passed",
        "errors": errors,
        "warnings": warnings,
        "limitations": [
            "Independent review must assess severity rationale and causal claims.",
            "Available source is checked against citations. Deployment and historical tool-run provenance are unverified.",
        ],
    }


def review_file(path: Path, root: Path) -> dict:
    return review(read_json(path), root)
