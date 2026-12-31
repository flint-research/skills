"""Compare declared data processing, purpose, retention and deletion coverage."""

from __future__ import annotations

from collections import defaultdict, deque

from . import SCHEMA_VERSION
from .records import canonical, digest, indexed

SECTIONS = ("systems", "purposes", "datasets", "flows", "retention", "deletion", "access")
SENSITIVE = {"precise-location", "health", "biometric", "financial", "authentication-secret"}

CONTROLS = {
    "classification-unknown": (
        "Confirm the data category and record whether the field is personal or sensitive.",
        "Review a synthetic column with the same schema and confirm its classification against the specification.",
    ),
    "purpose-unknown": (
        "Assign a specific processing purpose to this collection or flow and document its required fields.",
        "Use a synthetic event to confirm the expected purpose and allowed field list.",
    ),
    "minimization-unassessed": (
        "Define a purpose-specific field allowlist and map which fields the flow carries.",
        "Send a synthetic record with an extra field and confirm the outbound schema drops it.",
    ),
    "outside-purpose-allowlist": (
        "Remove fields outside the purpose allowlist or have the owner justify and document a revised requirement.",
        "Use synthetic records to confirm only allowlisted fields are collected or forwarded.",
    ),
    "sensitive-logging": (
        "Keep sensitive values out of logs and use an allowlisted event schema with redaction at emission.",
        "Emit synthetic sensitive values and confirm all designated log sinks receive only safe fields.",
    ),
    "access-unassessed": (
        "Record the intended audience, review its access scope and limit it to purpose-specific fields.",
        "Use a synthetic account in a nonproduction role and confirm access matches the approved field list.",
    ),
    "recipient-unassessed": (
        "Record the recipient role, approved purpose, fields and retention arrangement before relying on this transfer.",
        "Use a mock recipient to verify its configured delivery contains only the reviewed field set.",
    ),
    "boundary-unknown": (
        "Identify the destination boundary and applicable recipient constraints.",
        "Compare the declared destination with the documented deployment using a synthetic route.",
    ),
    "persistence-unknown": (
        "Document whether the destination persists or caches the dataset.",
        "Use a synthetic record and inspect only the authorized test stores and caches.",
    ),
    "retention-incomplete": (
        "Declare the retention duration, start event and disposal method at this location.",
        "Advance a synthetic test record past the configured expiry and verify its documented disposal behavior.",
    ),
    "retention-location-unmapped": (
        "Reconcile the retention declaration with the processing inventory and identify the corresponding copy.",
        "Trace a synthetic record through the documented destinations and match each copy to its retention policy.",
    ),
    "deletion-path-unmapped": (
        "Map deletion from the origin through this copy, including retries or documented backup expiry.",
        "Delete a synthetic record and check each test destination after the documented processing window.",
    ),
    "sample-shape-drift": (
        "Reconcile the declared field inventory with the synthetic sample shape. Quarantine unmapped fields from processing.",
        "Submit a synthetic record containing an unmapped field and confirm it triggers a schema review.",
    ),
}


def _require(key, lookup, relation):
    if key not in lookup:
        raise ValueError(f"{relation} refers to an unknown ID")


def _catalog(doc):
    index = {section: indexed(doc[section], section) for section in SECTIONS}
    systems, purposes, datasets = (index[s] for s in ("systems", "purposes", "datasets"))
    seen_fields = set()
    for dataset in datasets.values():
        seen_fields_for_dataset = set(indexed(dataset["fields"], "field"))
        if seen_fields & seen_fields_for_dataset:
            raise ValueError("field IDs must be unique across datasets")
        seen_fields.update(seen_fields_for_dataset)
        if len(seen_fields) > 4096:
            raise ValueError("inventory exceeds its total field limit")
        _require(dataset["origin_system_id"], systems, "dataset origin")
        if dataset["purpose_id"] is not None:
            _require(dataset["purpose_id"], purposes, "dataset purpose")
    for purpose in purposes.values():
        if purpose["necessary_field_ids"] is not None and not set(purpose["necessary_field_ids"]) <= seen_fields:
            raise ValueError("purpose refers to an unknown field ID")
    pairs = set()
    for policy in index["retention"].values():
        _require(policy["dataset_id"], datasets, "retention dataset")
        _require(policy["system_id"], systems, "retention location")
        pair = policy["dataset_id"], policy["system_id"]
        if pair in pairs:
            raise ValueError("duplicate retention policy for a dataset and system")
        pairs.add(pair)
    for section in ("flows", "deletion"):
        for edge in index[section].values():
            _require(edge["dataset_id"], datasets, "edge dataset")
            _require(edge["from_system_id"], systems, "edge origin")
            _require(edge["to_system_id"], systems, "edge destination")
            if section == "flows":
                if edge["purpose_id"] is not None:
                    _require(edge["purpose_id"], purposes, "flow purpose")
                ids = edge["field_ids"]
                if ids is not None and not set(ids) <= {field["id"] for field in datasets[edge["dataset_id"]]["fields"]}:
                    raise ValueError("flow field IDs must belong to the declared dataset")
    for grant in index["access"].values():
        _require(grant["dataset_id"], datasets, "access dataset")
        _require(grant["system_id"], systems, "access location")
        if grant["purpose_id"] is not None:
            _require(grant["purpose_id"], purposes, "access purpose")
        ids = grant["field_ids"]
        if ids is not None and not set(ids) <= {f["id"] for f in datasets[grant["dataset_id"]]["fields"]}:
            raise ValueError("access field IDs must belong to the declared dataset")
    return index


def _with_evidence(doc, evidence):
    result = {}
    for section in SECTIONS:
        records = {}
        for position, obj in enumerate(doc[section]):
            pointer = f"/{section}/{position}"
            ref = evidence.add(pointer, f"Declared {section} entry {obj['id']}")
            record = {**obj, "evidence_ids": [ref]}
            if section == "datasets":
                record["fields"] = [
                    {**field, "evidence_ids": [evidence.add(f"{pointer}/fields/{i}", "Declared field classification")]}
                    for i, field in enumerate(obj["fields"])
                ]
            records[obj["id"]] = record
        result[section] = records
    return result


def _deletion_tree(origin, edges):
    visited = {origin: []}
    pending = deque([origin])
    while pending:
        earliest = pending.popleft()
        for edge in edges.get(earliest, ()):
            target = edge["to_system_id"]
            if target not in visited and edge["mechanism"] is not None:
                visited[target] = visited[earliest] + edge["evidence_ids"]
                pending.append(target)
    return visited


class Review:
    def __init__(self, doc, evidence):
        _catalog(doc)
        self.entries = _with_evidence(doc, evidence)
        self.risks = {}

    def risk(self, rule, dataset, priority, verdict, scope, refs):
        key = "PRV-" + digest(canonical([rule, dataset, scope]))[:16]
        control, check = CONTROLS[rule]
        self.risks[key] = {
            "claim_id": key, "claim_type": rule, "dataset_id": dataset, "priority": priority, "verdict": verdict,
            "scope_ids": scope, "evidence_ids": sorted(set(refs)),
            "confidence_rationale": "Compared supplied metadata. Operational enforcement is unverified.",
            "reviewer_record": None, "control": control, "synthetic_check": check,
        }

    def _purpose(self, dataset, purpose_id, fields, activity):
        base = dataset["id"]
        refs = dataset["evidence_ids"] + activity["evidence_ids"]
        sid = activity["id"]
        purpose = self.entries["purposes"].get(purpose_id)
        if purpose is None or purpose["category"] == "unknown":
            self.risk("purpose-unknown", base, "medium", "unknown", [sid], refs + (purpose or {}).get("evidence_ids", []))
            return
        needs = purpose["necessary_field_ids"]
        refs += purpose["evidence_ids"]
        if needs is None or fields is None:
            self.risk("minimization-unassessed", base, "medium", "unknown", [sid, purpose_id], refs)
            return
        allowed = set(needs)
        explicit = [f for f in dataset["fields"] if f["id"] in fields and f["id"] not in allowed]
        for verdict, group in (
            ("observed", [f for f in explicit if f["category"] not in ("unknown", "non-personal")]),
            ("unknown", [f for f in explicit if f["category"] == "unknown"]),
        ):
            if group:
                priority = "high" if any(f["category"] in SENSITIVE for f in group) else "medium"
                self.risk("outside-purpose-allowlist", base, priority, verdict,
                          [sid, purpose_id, *sorted(f["id"] for f in group)], refs)

    def flow_checks(self):
        located = defaultdict(list)
        for d in self.entries["datasets"].values():
            for field in d["fields"]:
                if field["category"] == "unknown":
                    self.risk("classification-unknown", d["id"], "medium", "unknown", [field["id"]], field["evidence_ids"])
            self._purpose(d, d["purpose_id"], {field["id"] for field in d["fields"]}, d)
            located[(d["id"], d["origin_system_id"])].append((d["origin_persists"], d["evidence_ids"]))
        for flow in self.entries["flows"].values():
            d = self.entries["datasets"][flow["dataset_id"]]
            dest = self.entries["systems"][flow["to_system_id"]]
            refs = d["evidence_ids"] + flow["evidence_ids"] + dest["evidence_ids"]
            self._purpose(d, flow["purpose_id"], None if flow["field_ids"] is None else set(flow["field_ids"]), flow)
            located[(d["id"], dest["id"])].append((flow["persists"], flow["evidence_ids"]))
            if dest["boundary"] == "unknown":
                self.risk("boundary-unknown", d["id"], "medium", "unknown", [flow["id"], dest["id"]], refs)
            if dest["boundary"] == "external" and (dest["role"] in ("unknown", "internal")
                                                  or dest["transfer_reviewed"] is not True):
                self.risk("recipient-unassessed", d["id"], "high", "unknown", [flow["id"], dest["id"]], refs)
            if flow["kind"] == "log" or dest["kind"] == "log":
                field_ids = None if flow["field_ids"] is None else set(flow["field_ids"])
                fields = sorted(f["id"] for f in d["fields"] if f["category"] in SENSITIVE
                                and (field_ids is None or f["id"] in field_ids))
                if fields:
                    self.risk("sensitive-logging", d["id"], "high", "unknown" if field_ids is None else "observed",
                              [flow["id"], *fields], refs)
        for grant in self.entries["access"].values():
            d = self.entries["datasets"][grant["dataset_id"]]
            field_ids = None if grant["field_ids"] is None else set(grant["field_ids"])
            self._purpose(d, grant["purpose_id"], field_ids, grant)
            if grant["audience"] == "unknown" or grant["reviewed"] is not True:
                self.risk("access-unassessed", d["id"], "medium", "unknown",
                          [grant["id"], grant["system_id"]], d["evidence_ids"] + grant["evidence_ids"])
        return located

    def retention_matrix(self, sites):
        policies = {(r["dataset_id"], r["system_id"]): r for r in self.entries["retention"].values()}
        trees = defaultdict(lambda: defaultdict(list))
        for edge in self.entries["deletion"].values():
            trees[edge["dataset_id"]][edge["from_system_id"]].append(edge)
        paths = {d["id"]: _deletion_tree(d["origin_system_id"], trees[d["id"]])
                 for d in self.entries["datasets"].values()}
        matrix = []
        for (dataset_id, system_id), declarations in sorted(sites.items()):
            values = [v for v, _ in declarations]
            persistent = True if True in values else None if None in values else False
            policy = policies.get((dataset_id, system_id))
            origin = self.entries["datasets"][dataset_id]["origin_system_id"]
            refs = [ref for _, links in declarations for ref in links]
            refs += (policy or {}).get("evidence_ids", [])
            route = paths[dataset_id].get(system_id)
            if persistent is None:
                deletion = "persistence-unknown"
                self.risk("persistence-unknown", dataset_id, "medium", "unknown", [system_id], refs)
            elif not persistent:
                deletion = "not-applicable"
            else:
                deletion = ("origin" if system_id == origin else
                            "declared-path" if route is not None else "path-unmapped")
                if deletion == "path-unmapped":
                    self.risk("deletion-path-unmapped", dataset_id, "high", "unknown", [system_id], refs)
                if not policy or any(policy[key] is None for key in ("duration_days", "trigger", "disposal")):
                    self.risk("retention-incomplete", dataset_id, "medium", "unknown", [system_id], refs)
            matrix.append({"dataset_id": dataset_id, "system_id": system_id, "persistent": persistent,
                           "policy": policy, "deletion_status": deletion,
                           "deletion_evidence_ids": route or [], "evidence_ids": sorted(set(refs + (route or [])))})
        unmapped = []
        for key in sorted(policies.keys() - sites.keys()):
            policy = policies[key]
            self.risk("retention-location-unmapped", policy["dataset_id"], "medium", "unknown",
                      [policy["id"], policy["system_id"]], policy["evidence_ids"])
            unmapped.append(policy)
        return matrix, unmapped

    def run(self, summaries):
        sites = self.flow_checks()
        rows, unmapped = self.retention_matrix(sites)
        for index, item in enumerate(summaries, 1):
            if item["rows_with_unmapped_fields"]:
                self.risk("sample-shape-drift", item["dataset_id"], "medium", "observed",
                          [f"SAMPLE{index}"], item["evidence_ids"])
        risks = sorted(self.risks.values(), key=lambda entry: (entry["priority"] != "high", entry["claim_id"]))
        sections = self.entries
        return {
            "data-inventory.json": {"schema_version": SCHEMA_VERSION,
                **{name: list(sections[name].values()) for name in ("systems", "purposes", "datasets")},
                "sample_summaries": summaries},
            "processing-flows.json": {"schema_version": SCHEMA_VERSION,
                **{name: list(sections[name].values()) for name in ("flows", "deletion", "access")}},
            "retention-matrix.json": {"schema_version": SCHEMA_VERSION, "rows": rows, "unmapped_policies": unmapped},
            "controls-checklist.json": {"schema_version": SCHEMA_VERSION, "controls": risks},
        }
