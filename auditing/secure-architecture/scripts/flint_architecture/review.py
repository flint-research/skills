"""Derive scoped design review questions from declared model records."""

from collections import defaultdict
from dataclasses import dataclass

from .model import PROTOCOL_GROUPS
from .records import canonical, digest

CONTROL_CHECKS = {
    "authentication": "Record how the receiving component establishes the caller identity at this interface.",
    "authorization": "Specify the allowed identities and operations and where the policy decision is enforced.",
    "transport-integrity": "Name the authenticated transport policy and its enforcement endpoints.",
    "transit-confidentiality": "Identify protection for sensitive assets over this flow and review each termination point.",
    "storage-confidentiality": "Record the storage protection, access scope and key owner for this asset.",
    "message-authenticity": "Document how the consumer verifies the claimed producer and binds it to an approved identity.",
    "message-integrity": "Document how the consumer verifies message integrity before using the declared fields.",
    "audit-log": "Name the required decision records and the owner responsible for review and retention.",
    "failure-isolation": "Record the expected behavior when the dependency is delayed or unavailable.",
    "retry-budget": "Specify retry and queue limits and the condition that ends retrying.",
    "privilege-separation": "Record which administrative operation is approved for each role and who reviews the grant.",
    "transition-authorization": "Map each permitted actor to the transition and document its authorization gate.",
    "state-invariant": "State the invariant and identify each transition that must preserve it.",
    "progress-condition": "State what enables progress and how the design treats delay or failure.",
}


@dataclass(frozen=True)
class Rule:
    category: str
    concern: str
    kinds: tuple
    priority: str = "medium"


RULES = {
    "boundary-authentication": Rule("spoofing", "The receiver needs a defined way to establish the caller identity.",
                                    ("authentication",)),
    "queue-authenticity": Rule("spoofing", "The consumer needs a defined way to establish the message producer.",
                               ("message-authenticity",)),
    "boundary-authorization": Rule("elevation-of-privilege", "The receiver needs a policy for allowed operations.",
                                   ("authorization",)),
    "boundary-integrity": Rule("tampering", "The flow needs a documented integrity guarantee.", ("transport-integrity",)),
    "queue-integrity": Rule("tampering", "The message flow needs a documented integrity guarantee.",
                            ("message-integrity",)),
    "sensitive-transit": Rule("information-disclosure", "Sensitive assets need a confidentiality decision in transit.",
                              ("transit-confidentiality",), "high"),
    "sensitive-storage": Rule("information-disclosure", "The destination needs a storage confidentiality decision.",
                               ("storage-confidentiality",), "high"),
    "change-audit": Rule("repudiation", "Administrative decisions need an attributable record.", ("audit-log",)),
    "dependency-reliability": Rule("denial-of-service", "The design needs to account for dependency or queue failure.",
                                  ("failure-isolation", "retry-budget")),
    "administrative-privilege": Rule("elevation-of-privilege", "Administrative scope needs a privilege separation decision.",
                                    ("privilege-separation",), "high"),
    "privileged-transition": Rule("elevation-of-privilege", "The design needs a decision about who can authorize the transition.",
                                  ("transition-authorization",), "high"),
}
CHECK_GAPS = {
    "flow-zone": "Confirm the trust zones for both endpoints.",
    "flow-identity": "Specify the calling or producing identity.",
    "flow-assets": "List the assets carried here and classify any unknown assets.",
    "control-detail": "Assign a control owner and document a verification criterion.",
    "design-assumption": "Confirm the design assumption before using it as evidence of deployment behavior.",
    "diagram-reconciliation": "Reconcile the diagram line with the supplied design model.",
    "protocol-transition": "Define the required transition or update the stated requirement.",
    "protocol-control": "Map the requirement to an owned control with a verification criterion.",
    "protocol-failure": "Identify the transition affected by the failure mode.",
}
CHAIN_REVIEW = {"evm": "evm-audit", "solana": "solana-audit", "ton": "ton-audit", "move": "move-audit"}


def merged(*sources):
    return list(dict.fromkeys(ref for refs in sources for ref in refs))


def collect_controls(snapshot):
    index = defaultdict(list)
    for control in snapshot.records("controls").values():
        index[(control["scope"], control["target"])].append(control)
    return index


def boundary_records(snapshot, diagram_refs):
    zones = snapshot.records("zones")
    components = snapshot.records("components")
    for flow in snapshot.records("flows").values():
        start, end = components[flow["from"]], components[flow["to"]]
        origin, destination = zones.get(start["zone"]), zones.get(end["zone"])
        known = origin is not None and destination is not None
        sources = [flow, start, end, *[z for z in (origin, destination) if z is not None]]
        assumed = any(row["basis"] == "assumed" for row in sources)
        failure_domains = [z.get("failure_domain") if z else None for z in (origin, destination)]
        failure = ("unknown" if None in failure_domains else
                   "shared" if failure_domains[0] == failure_domains[1] else "separate")
        yield {
            "flow_id": flow["id"], "from_zone": start["zone"], "to_zone": end["zone"],
            "relation": ("unknown" if not known else "within-zone" if origin["id"] == destination["id"] else "crossing"),
            "basis": "unknown" if not known else "assumed" if assumed else "stated",
            "failure_domain_relation": failure, "evidence_ids": merged(*[row["evidence_ids"] for row in sources],
                                                                        diagram_refs.get(flow["id"], ())),
        }


def control_status(candidates, uncertainty):
    declared = [c for c in candidates if c["status"] == "documented" and c["basis"] == "stated"
                and c["owner"] is not None and c["verification"] is not None]
    if uncertainty:
        return "unresolved"
    if declared:
        return "addressed-in-design"
    return "unresolved" if any(c["status"] == "unknown" or c["basis"] == "assumed" for c in candidates) else "open"


def threat(scope, entity, rule_id, uncertain, owner, selected, refs):
    rule = RULES[rule_id]
    relevant = [c for c in selected if c["kind"] in rule.kinds]
    return {
        "id": "T-" + digest(canonical([scope, entity, rule_id])),
        "scope": scope, "entity_id": entity, "rule": rule_id, "stride": rule.category,
        "scenario": rule.concern, "status": control_status(relevant, uncertain), "priority": rule.priority,
        "review_owner": owner, "control_ids": [c["id"] for c in relevant], "control_options": list(rule.kinds),
        "evidence_ids": merged(refs, *[c["evidence_ids"] for c in relevant]),
    }


def decision(scope, target, code, refs):
    return {"id": "D-" + digest(canonical([scope, target, code])), "scope": scope, "entity_id": target,
            "reason": code, "next_step": CHECK_GAPS[code], "evidence_ids": refs}


def flow_review(snapshot, boundaries, controls):
    components = snapshot.records("components")
    zones = snapshot.records("zones")
    threats, decisions = [], []
    for boundary in boundaries:
        fid = boundary["flow_id"]
        flow = snapshot.records("flows")[fid]
        origin, destination = components[flow["from"]], components[flow["to"]]
        dest_zone = zones.get(boundary["to_zone"], {})
        owner = destination["owner"] or dest_zone.get("owner")
        queue = flow["purpose"] == "message" or "queue" in (origin["kind"], destination["kind"])
        admin = flow["purpose"] == "administration" or destination["kind"] == "control-plane"
        dependency = flow["purpose"] == "dependency" or destination["kind"] == "external"
        relevant = controls.get(("flow", fid), ())
        scope_uncertain = boundary["basis"] != "stated"
        assets = [snapshot.records("assets")[aid] for aid in flow["assets"]]
        identity = snapshot.records("identities").get(flow["identity"])
        refs = merged(boundary["evidence_ids"], *[a["evidence_ids"] for a in assets],
                      identity["evidence_ids"] if identity else ())
        rules = {}
        if boundary["relation"] != "within-zone" or scope_uncertain or queue or admin:
            rules["queue-authenticity" if queue else "boundary-authentication"] = (
                scope_uncertain or identity is None or identity["basis"] == "assumed"
            )
            rules["boundary-authorization"] = scope_uncertain
            rules["queue-integrity" if queue else "boundary-integrity"] = scope_uncertain
        if any(a["classification"] in {"sensitive", "restricted"} for a in assets):
            asset_uncertain = scope_uncertain or any(a["basis"] == "assumed" for a in assets)
            if boundary["relation"] != "within-zone" or scope_uncertain:
                rules["sensitive-transit"] = asset_uncertain
            if destination["kind"] == "store" or flow["purpose"] == "storage":
                rules["sensitive-storage"] = asset_uncertain
        if admin:
            rules["change-audit"] = scope_uncertain
            rules["administrative-privilege"] = scope_uncertain
        if queue or dependency or boundary["failure_domain_relation"] == "separate":
            rules["dependency-reliability"] = scope_uncertain
        threats.extend(threat("flow", fid, rule_id, uncertain, owner, relevant, refs)
                       for rule_id, uncertain in sorted(rules.items()))
        if scope_uncertain:
            decisions.append(decision("flow", fid, "flow-zone", refs))
        if identity is None or identity["basis"] == "assumed":
            decisions.append(decision("flow", fid, "flow-identity", refs))
        if not assets or any(a["classification"] == "unknown" or a["basis"] == "assumed" for a in assets):
            decisions.append(decision("flow", fid, "flow-assets", refs))
    return threats, decisions


def protocol_review(snapshot, controls):
    if snapshot.protocol is None:
        return [], [], []
    trace, threats, decisions = [], [], []
    transitions = snapshot.records("transitions")
    for row in transitions.values():
        if not row["privileged"]:
            continue
        actor = snapshot.records("identities")[row["actor"]]
        relevant = controls.get(("transition", row["id"]), ())
        refs = merged(row["evidence_ids"], actor["evidence_ids"])
        threats.append(threat("transition", row["id"], "privileged-transition",
                              "assumed" in (row["basis"], actor["basis"]), actor["owner"], relevant, refs))
    for req in snapshot.records("requirements").values():
        rid, tid = req["id"], req["transition"]
        transition = transitions.get(tid)
        scope = "system" if tid is None else "linked" if transition else "missing"
        kind = "state-invariant" if req["kind"] == "safety" else "progress-condition"
        relevant = [c for c in controls.get(("requirement", rid), ()) if c["kind"] == kind]
        refs = merged(req["evidence_ids"], transition["evidence_ids"] if transition else (),
                      *[c["evidence_ids"] for c in relevant])
        uncertain = req["basis"] == "assumed" or scope == "missing" or (transition and transition["basis"] == "assumed")
        status = control_status(relevant, uncertain)
        if scope == "missing":
            decisions.append(decision("requirement", rid, "protocol-transition", refs))
        if status != "addressed-in-design":
            decisions.append(decision("requirement", rid, "protocol-control", refs))
        chain_audit = CHAIN_REVIEW.get(snapshot.protocol["platform"])
        behavioral = ({"target": chain_audit, "expected_behavior": req["description"]}
                      if chain_audit is not None else None)
        trace.append({
            "requirement_id": rid, "kind": req["kind"], "transition_id": tid, "transition_scope": scope,
            "control_kind": kind, "control_ids": [c["id"] for c in relevant], "status": status,
            "formalization": {"target": "formal-verification.property-formalization", "predicate_intent": req["description"],
                              "scope": "transition" if tid is not None else "system"},
            "behavioral_review": behavioral,
            "evidence_ids": refs,
        })
    for row in snapshot.records("failure_modes").values():
        if row["transition"] is not None and row["transition"] not in transitions:
            decisions.append(decision("failure-mode", row["id"], "protocol-failure", row["evidence_ids"]))
    return trace, threats, decisions


def inspect(snapshot, diagram, diagram_refs):
    controls = collect_controls(snapshot)
    boundaries = list(boundary_records(snapshot, diagram_refs))
    threats, decisions = flow_review(snapshot, boundaries, controls)
    trace, protocol_threats, protocol_decisions = protocol_review(snapshot, controls)
    threats.extend(protocol_threats)
    decisions.extend(protocol_decisions)
    for scope in ("assumptions", "economic_assumptions"):
        for row in snapshot.records(scope).values():
            decisions.append(decision(scope, row["id"], "design-assumption", row["evidence_ids"]))
    for row in snapshot.records("controls").values():
        if row["owner"] is None or row["verification"] is None:
            decisions.append(decision("control", row["id"], "control-detail", row["evidence_ids"]))
    for row in diagram:
        if row["status"] not in {"matched", "matched-node"}:
            decisions.append(decision("diagram", f"line-{row['line']}", "diagram-reconciliation", row["evidence_ids"]))
    protocol = snapshot.protocol
    model = {
        "system": snapshot.system,
        **{name: list(group.values()) for name, group in snapshot.groups.items()},
        "protocol": ({**protocol, **{name: list(protocol[name].values()) for name in PROTOCOL_GROUPS}}
                     if protocol is not None else None),
    }
    return {
        "model": model, "boundaries": boundaries, "threats": sorted(threats, key=lambda row: row["id"]),
        "decisions": sorted(decisions, key=lambda row: row["id"]), "trace": trace, "diagram": diagram,
    }
