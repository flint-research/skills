"""Build scoped proof records from the model, solver checks and replay."""

from . import SCHEMA_VERSION
from .records import canonical, digest, json_file
from .solver import classify, solve
from .worker import outcome

LABELS = {
    "proven-under-assumptions": "The negated property was unsatisfiable over the stated mathematical model.",
    "bounded-only": "The negated property was unsatisfiable within the explicit search bounds.",
    "counterexample": "An assignment satisfied the assumptions and search bounds and falsified the mathematical property.",
    "infeasible-domain": "The assumptions and any search bounds admit no assignments.",
    "unknown": "The solver and replay checks did not establish a verdict.",
    "timeout": "The check reached its time budget.",
    "unsupported": "The supplied obligation or selected solver is outside the supported contract.",
}
VERDICTS = {"proven-under-assumptions": "supported", "bounded-only": "supported",
            "counterexample": "rejected"}
LIMITS = [
    "The verifier checks mathematical predicates. Model-to-source correspondence requires human review.",
    "Integer arithmetic uses mathematical integers. Search bounds restrict admissible input assignments.",
    "Symbolic proof assurance depends on the selected solver’s unsatisfiability result.",
]


def packaged(rows):
    return {"schema_version": SCHEMA_VERSION, "records": rows}


def verify(model, model_sha, model_ref, sources, evidence, engine, timeout_ms):
    assumptions, properties, receipts, results, counterexamples, claims = [], [], [], [], [], []
    for idx, assumption in enumerate(model.assumptions):
        ref = evidence.add("input:model", model_sha, f"/assumptions/{idx}", "Read stated assumption.",
                           "declaration", "The submitter supplies the justification and predicate.")
        assumptions.append({**assumption.data, "supported": assumption.term is not None, "evidence_ids": [ref]})
    pending = []
    for idx, prop in enumerate(model.properties):
        prop_id = prop.data["id"]
        ref = evidence.add("input:model", model_sha, f"/properties/{idx}", "Read stated property.",
                           "declaration", "The submitter supplies the description and predicate.")
        property_sha = digest(canonical(prop.data))
        properties.append({**prop.data, "sha256": property_sha, "supported": prop.term is not None,
                           "evidence_ids": [ref, sources[prop_id]]})
        problem = model.obligation(prop, engine, timeout_ms)
        scope_hash = digest(canonical({key: value for key, value in problem.items() if key not in ("engine", "timeout_ms")}))
        blocker = model.blocker(prop, engine)
        checked = outcome(None, "skipped", "skipped", blocker) if blocker else solve(problem)
        status, values = classify(model, prop, checked, blocker)
        assignment = checked["assignment"]
        receipt = {
            "property_id": prop_id, "obligation_sha256": scope_hash, "engine": engine,
            "timeout_ms": timeout_ms, **{key: value for key, value in checked.items() if key != "assignment"},
            "assignment_sha256": digest(canonical(assignment)) if assignment is not None else None,
            "replay": "validated" if values is not None else "failed" if checked["violation"] == "sat" else "not-run",
        }
        receipts.append(receipt)
        pending.append((prop_id, property_sha, scope_hash, status, values, ref, checked["engine_version"]))
    solver_log = packaged(receipts)
    log_sha = digest(json_file(solver_log))
    for idx, (prop_id, property_sha, scope_hash, status, values, ref, version) in enumerate(pending):
        log_ref = evidence.add(
            "output:solver-log", log_sha, f"/records/{idx}", f"Recorded solver result {status}.",
            "tool", "Each query describes the supplied model and configured search scope.",
        )
        refs = [ref, sources[prop_id], model_ref, *[row["evidence_ids"][0] for row in assumptions], log_ref]
        results.append({
            "property_id": prop_id, "property_sha256": property_sha, "obligation_sha256": scope_hash,
            "status": status, "engine": engine, "engine_version": version, "bounded": bool(model.bounds),
            "timeout_ms": timeout_ms, "evidence_ids": refs,
        })
        if values is not None:
            replay_ref = evidence.add(
                "output:solver-log", log_sha, f"/records/{idx}", "Re-evaluated a falsifying assignment.",
                "replay", "Replay checks the validated mathematical predicates locally.",
            )
            counterexamples.append({"property_id": prop_id, "obligation_sha256": scope_hash, "assignment": values,
                                    "validated": True, "evidence_ids": [*refs, replay_ref]})
            refs = [*refs, replay_ref]
        claims.append({
            "claim_id": "C-" + digest(canonical([prop_id, scope_hash])),
            "claim_type": "mathematical_property", "property_id": prop_id,
            "verdict": VERDICTS.get(status, "unknown"), "confidence_rationale": LABELS[status],
            "reviewer": "flint-formal-verification", "evidence_ids": refs,
        })
    return {
        "properties.json": packaged(properties), "assumptions.json": packaged(assumptions),
        "proof-runs.json": packaged(results), "counterexamples.json": packaged(counterexamples),
        "claims.json": packaged(claims), "solver-log.json": solver_log,
    }


def report(run, files):
    versions = ", ".join(f"`{item}`" for item in run["tools"]["engine_versions"]) or "unavailable"
    lines = ["# Formal Verification", "", f"Engine `{run['engine']}`. Reported version {versions}.",
             f"Time budget per property {files['proof-runs.json']['records'][0]['timeout_ms']} ms.", "",
             "| Property | Result | Evidence |", "|---|---|---|"]
    for row in files["proof-runs.json"]["records"]:
        status = row["status"]
        lines.append(f"| `{row['property_id']}` | `{status}`. {LABELS[status]} | `{row['evidence_ids'][-1]}` |")
    assumptions = files["assumptions.json"]["records"]
    if assumptions:
        lines += ["", "## Assumptions", ""]
        for row in assumptions:
            lines.append(f"- `{row['id']}`. Evidence `{row['evidence_ids'][0]}`.")
        lines.append("See `assumptions.json` for predicates and justifications.")
    if run["bounds"]:
        lines += ["", "## Search bounds", ""]
        lines += [f"- `{name}` ranges from {low} through {high}, inclusive."
                  for name, (low, high) in sorted(run["bounds"].items())]
    lines += ["", "## Scope", ""]
    lines += [f"- {gap}" for gap in run["coverage_gaps"]]
    return "\n".join(lines) + "\n"
