"""Compare normalized model records and derived review status by stable identifier."""

from .model import GROUPS, PROTOCOL_GROUPS


def index(view, artifact):
    model = view["model"]
    protocol = model["protocol"]
    records = {name: {row["id"]: row for row in model[name]} for name in GROUPS}
    records.update({
        name: {row["id"]: row for row in protocol[name]} if protocol else {} for name in PROTOCOL_GROUPS
    })
    records["protocol"] = ({"protocol": {k: protocol[k] for k in ("platform", "states", "initial_state")}
                            | {"evidence_ids": [artifact]}} if protocol else {})
    records["trust-boundaries"] = {r["flow_id"]: r for r in view["boundaries"]}
    records["threats"] = {r["id"]: r for r in view["threats"]}
    records["decisions"] = {r["id"]: r for r in view["decisions"]}
    records["traceability"] = {r["requirement_id"]: r for r in view["trace"]}
    return records


def value(row):
    return None if row is None else {key: val for key, val in row.items() if key != "evidence_ids"}


def compare(before, after, original, updated):
    left, right = index(before, original), index(after, updated)
    for collection, records in left.items():
        later = right[collection]
        for key in sorted(records.keys() | later.keys()):
            old, new = records.get(key), later.get(key)
            prior, current = value(old), value(new)
            if prior == current:
                continue
            status = "added" if old is None else "removed" if new is None else "changed"
            tags = []
            if prior and current and prior.get("basis") != current.get("basis") and "basis" in current:
                tags.append("changed-evidence-basis")
            if current and ((collection == "components" and current.get("kind") == "external")
                            or (collection == "flows" and current.get("purpose") == "dependency")):
                if not prior or (prior.get("kind"), prior.get("purpose")) != (current.get("kind"), current.get("purpose")):
                    tags.append("dependency-added")
            if collection == "trust-boundaries" and current and current["relation"] == "crossing":
                if not prior or prior["relation"] != "crossing":
                    tags.append("crossing-added")
            if collection in {"threats", "traceability"} and current and current["status"] != "addressed-in-design":
                if not prior or prior["status"] == "addressed-in-design":
                    tags.append("review-needed")
            fields = []
            if status == "changed":
                fields = [k for k in sorted(prior.keys() | current.keys()) if prior.get(k) != current.get(k)]
            yield {
                "collection": collection, "entity_id": key, "status": status, "changed_fields": fields,
                "tags": tags, "before": prior, "after": current,
                "evidence_ids": [*(old["evidence_ids"] if old else [original]),
                                 *(new["evidence_ids"] if new else [updated])],
            }
