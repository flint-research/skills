"""Choose specialist domains and capabilities from evidence, intent and scope."""

from __future__ import annotations

import uuid
from collections import defaultdict
from pathlib import Path

from . import BUNDLE, PLUGIN_ID, SCHEMA_VERSION, VERSION
from .recon import Classifier, git_commit, scan, supplied
from .records import AuditError, now, read_json, redact, write_json
from .registry import STAGES, Registry

STATUSES = ("pending", "completed", "skipped", "unavailable", "incomplete", "failed")


def check(run: Path, name: str, **fields) -> dict:
    """Update one check file. Separate files keep parallel specialists from overwriting each other."""
    path = run / "checks" / f"{name}.json"
    row = read_json(path) if path.is_file() else {
        "schema_version": SCHEMA_VERSION, "check_id": name, "status": "pending", "note": None, "reviewer": None,
        "outputs": [], "handoffs": [], "missing_inputs": []}
    row.update(redact(fields), updated_at=now())
    write_json(path, row)
    return row


def load_checks(run: Path) -> dict[str, dict]:
    return {row["check_id"]: row for row in (read_json(p) for p in sorted((run / "checks").glob("*.json")))}


def hits(recon) -> dict[str, dict[str, list[str]]]:
    found = defaultdict(lambda: defaultdict(list))
    for row in (*recon["files"], *recon["supplied"]):
        for key in row["signals"]:
            domain, signal = key.split(".", 1)
            found[domain][signal].append(row["path"])
    return found


def choose(registry: Registry, found, mode: str, wanted) -> dict[str, tuple[bool, str]]:
    primary = {d: sorted(s for s in found.get(d, ()) if row["routing"]["signals"][s]["primary"])
               for d, row in registry.specialists.items()}
    active = [d for d in registry.specialists if primary[d]]
    choice = {}
    for domain, row in registry.specialists.items():
        routing, weak = row["routing"], sorted(found.get(domain, ()))
        others = [d for d in active if d != domain]
        trigger = routing.get("activate_with")
        joined = [d for d in others if trigger and d in trigger["domains"]]
        if mode == "explicit":
            result = (domain in wanted, "Requested explicitly." if domain in wanted else "Outside the requested domains.")
            if domain in wanted and not weak:
                result = (True, "Requested explicitly. No matching evidence was found in scope.")
        elif primary[domain]:
            result = (True, f"Matched {', '.join(primary[domain])}.")
        elif trigger and len(joined) >= trigger["count"]:
            result = (True, f"The scope joins {', '.join(joined)}, so their trust boundaries need a shared model.")
        elif mode == "full" and weak:
            result = (True, f"Full review requested and matched {', '.join(weak)}.")
        elif mode == "full" and routing.get("cross_cutting") and others:
            result = (True, "Full review requested. This review covers the other selected domains.")
        elif weak:
            result = (False, f"Only supporting evidence matched ({', '.join(weak)}). Select it explicitly to include it.")
        else:
            result = (False, "No matching evidence in scope.")
        choice[domain] = result
    return choice


def capability_gap(capability, signals, mode, baseline) -> str | None:
    routing = capability["routing"]
    missing = [s for s in routing.get("requires", ()) if s not in signals]
    if routing["stage"] == "change" and not baseline:
        return "No baseline revision was supplied for a change review."
    if missing:
        return f"Needs supplied evidence: {', '.join(missing)}."
    if mode != "full" and signals and routing.get("when") and not set(routing["when"]) & set(signals):
        return f"No matching evidence: {', '.join(routing['when'])}."
    return None


def create(project: str, out: str, authorization: str, targets=(), excluded=(), domains=(), full=False,
           baseline=None, artifacts=()) -> tuple[Path, dict]:
    registry = Registry()
    if len(authorization.strip()) < 10:
        raise AuditError("state who authorized the review and what it covers with --authorization")
    if full and domains:
        raise AuditError("choose --full or --domain, not both")
    unknown = set(domains) - registry.specialists.keys()
    if unknown:
        raise AuditError(f"unknown domain {', '.join(sorted(unknown))}. Use {', '.join(registry.specialists)}")
    root, parent = Path(project).resolve(), Path(out).resolve()
    if not root.is_dir():
        raise AuditError("the project must be an existing directory")
    if any((p / "plan.json").is_file() and (p / "checks").is_dir() for p in (parent, *parent.parents)):
        raise AuditError("--out is inside an existing audit run. A specialist must not start another orchestrated audit")
    before = Path(baseline).resolve() if baseline else None
    if before and (not before.is_dir() or before == root):
        raise AuditError("--baseline must be a directory that holds the earlier revision")
    mode = "explicit" if domains else "full" if full else "auto"
    targets = list(targets) or ["."]
    classifier = Classifier(registry)
    recon = scan(root, targets, excluded, classifier, parent)
    recon["supplied"] = supplied(artifacts, classifier)
    found = hits(recon)
    choice = choose(registry, found, mode, domains)
    selected = [d for d in registry.specialists if choice[d][0]]

    tasks, skipped = {}, {}
    for domain in selected:
        row = registry.specialists[domain]
        rows = []
        for capability in sorted(row["capabilities"], key=lambda c: STAGES.index(c["routing"]["stage"])):
            gap = capability_gap(capability, found.get(domain, {}), mode, before)
            if gap:
                skipped[capability["id"]] = gap
            else:
                rows.append({"id": capability["id"], "stage": capability["routing"]["stage"],
                             "purpose": capability["purpose"], "skill": capability["skill"]})
        tasks[domain] = {"domain": domain, "plugin": row["id"], "helper": f"helper.{domain}",
                         "after": [d for d in row["routing"]["after"] if d in selected], "capabilities": rows}
    shared = [{"path": row["path"], "domains": owners} for row in recon["files"]
              if len(owners := [d for d in selected if any(s.startswith(d + ".") for s in row["signals"])]) > 1]
    limitations = []
    if recon["skipped"]:
        limitations.append(f"{len(recon['skipped'])} paths were not read. See recon.json for each reason.")
    limitations += [f"{row['count']} {row['label']} file(s) have no supporting specialist." for row in recon["unsupported"]]
    if not recon["files"]:
        limitations.append("The selected scope contains no readable files.")
    run = parent / f"{now()[:10]}-{uuid.uuid4().hex[:12]}"
    plan = {
        "schema_version": SCHEMA_VERSION, "plugin_id": PLUGIN_ID, "plugin_version": VERSION, "run_id": run.name,
        "created_at": now(), "status": "ready" if tasks else "ambiguous" if found else "unsupported",
        "authorization": redact(authorization.strip()),
        "scope": {"project": str(root), "targets": targets, "excluded": list(excluded),
                  "baseline": str(before) if before else None},
        "revision": {"commit": git_commit(root), "tree_sha256": recon["tree_sha256"], "files": len(recon["files"])},
        "mode": mode, "bundle": str(BUNDLE),
        "domains": [{"domain": d, "selected": choice[d][0], "reason": choice[d][1],
                     "signals": {s: {"count": len(p), "examples": p[:5]} for s, p in sorted(found.get(d, {}).items())}}
                    for d in registry.specialists],
        "tasks": [tasks[d] for wave in registry.waves(selected) for d in wave], "waves": registry.waves(selected),
        "shared_files": shared,
        "boundaries": [row for row in registry.data["boundaries"] if set(row["domains"]) <= set(selected)],
        "limitations": limitations,
    }
    run.mkdir(parents=True)
    write_json(run / "recon.json", {"schema_version": SCHEMA_VERSION, **recon})
    write_json(run / "plan.json", plan)
    for task in tasks.values():
        check(run, task["helper"])
        for capability in task["capabilities"]:
            check(run, capability["id"])
    for name, reason in skipped.items():
        check(run, name, status="skipped", note=reason)
    return run, plan


def load(run_dir: str) -> tuple[Path, dict, dict]:
    run = Path(run_dir).resolve()
    if not (run / "plan.json").is_file():
        raise AuditError("not an audit run directory: plan.json is missing")
    return run, read_json(run / "plan.json"), read_json(run / "recon.json")
