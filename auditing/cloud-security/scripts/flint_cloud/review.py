"""Assemble evidence-linked inventories, findings and comparison records."""

from collections import Counter

from . import SCHEMA_VERSION
from .controls import SUPPORTED_FORMATS, projection
from .records import canonical, digest
from .source import resources

# Severity describes triage priority for the declaration and does not predict impact.
RULES = {
    "storage_acl": ("S3-ACL", {"public": "high", "authenticated": "medium"},
                    "Review the bucket ACL and confirm ownership controls and Block Public Access."),
    "s3_public_access_block": ("S3-BPA", {"incomplete": "medium"},
                               "Review all four settings at the bucket, account and applicable organization layers."),
    "unrestricted_ingress": ("INGRESS", {True: "medium"},
                             "Confirm the intended source ranges, attachments and higher-priority controls."),
    "unrestricted_admin_ingress": ("ADMIN-INGRESS", {True: "high"},
                                   "Restrict management ingress to approved sources and verify effective firewall policy."),
    "trail_logging": ("TRAIL-LOGGING", {False: "medium"},
                      "Check the intended CloudTrail coverage, logging state and destination."),
    "anonymous_blob_access_configurable": ("AZURE-BLOB-ANONYMOUS", {True: "medium"},
                                           "Check the account guardrail and the configured access level of each container."),
    "storage_public_network": ("AZURE-STORAGE-NETWORK", {True: "medium"},
                               "Review the account firewall, default action and private endpoint requirements."),
    "gcs_public_access_prevention": ("GCS-PAP", {"inherited": "info"},
                                     "Confirm the effective organization policy for public access prevention."),
    "gcs_uniform_bucket_access": ("GCS-UNIFORM", {False: "info"},
                                  "Review both object ACLs and IAM bindings when uniform bucket-level access is disabled."),
    "pod_security_enforce": ("POD-SECURITY", {"privileged": "medium", None: "info"},
                             "Confirm the namespace enforcement level, cluster defaults and exemptions."),
}
IAM_PUBLIC = "Review the policy layer, conditions, attachments and higher-level restrictions for this declaration."
CONTROL_LABELS = {
    "storage_acl": "Storage ACL",
    "s3_public_access_block": "S3 Block Public Access",
    "gcs_public_access_prevention": "Cloud Storage public access prevention",
    "gcs_uniform_bucket_access": "Cloud Storage uniform bucket access",
    "pod_security_enforce": "Pod Security admission enforcement level",
}


def control_label(control):
    return CONTROL_LABELS.get(control, control.replace("_", " ").capitalize())


def packaged(rows):
    return {"schema_version": SCHEMA_VERSION, "records": rows}


def finding(code, resource_id, severity, message, followup, ref, subject_id=None):
    key = [resource_id, code, subject_id]
    return {
        "finding_id": "F-" + digest(canonical(key)), "resource_id": resource_id,
        "rule": code, "severity": severity, "summary": message, "follow_up": followup,
        "evidence_ids": [ref],
    }


def posture_findings(resource_id, controls, ref):
    for control, state in sorted(controls.items()):
        if control not in RULES:
            continue
        code, priorities, followup = RULES[control]
        if state not in priorities:
            continue
        value = "unknown" if state is None else str(state).lower()
        yield finding(code, resource_id, priorities[state],
                      f"{control_label(control)} is {value} in the supplied declaration.",
                      followup, ref)


def iam_findings(resource_id, edges, ref):
    for row in edges:
        if row["shadowed_by_explicit_deny"] or row["effect"] not in {"allow", "binding"}:
            continue
        principal = row["principal_scope"]
        if principal in {"public", "authenticated"}:
            yield finding("IAM-BROAD-PRINCIPAL", resource_id, "medium",
                          f"A policy statement or binding declares a {principal} principal scope.",
                          IAM_PUBLIC, ref, row["edge_id"])
        elif row["action_scope"] == row["resource_scope"] == "wildcard":
            yield finding("IAM-WILDCARD-SCOPE", resource_id, "medium",
                          "An allow statement uses wildcard actions and resources.", IAM_PUBLIC, ref, row["edge_id"])


def collect(doc, fmt, name, sha256, evidence, namespace):
    locator = f"input:{name}"
    artifact_ref = evidence.add(locator, sha256, "", "Reviewed supplied JSON artifact.")
    inventory, edges, findings = [], [], []
    gaps = set()
    # These projections omit every raw input value, including unsupported type names.
    for resource_id, resource in resources(doc, fmt, gaps, namespace):
        recognized = resource.source_type in SUPPORTED_FORMATS[fmt]
        controls, statements = projection(resource) if recognized else ({}, [])
        if resource.conditional:
            controls, statements = dict.fromkeys(controls), []
            gaps.add("Conditionally declared resources require review of resolved inputs.")
        if not recognized:
            gaps.add("One or more resource types have inventory coverage only.")
        if any(value is None for value in controls.values()) or controls.get("iam_statements_read") is False:
            gaps.add("One or more supported controls lack a resolved value in the supplied artifact.")
        resource_type = resource.source_type if recognized else "unsupported"
        ref = evidence.add(locator, sha256, resource.location, f"Read {resource_type} declaration.", "declaration")
        inventory.append({
            "resource_id": resource_id, "resource_type": resource_type, "conditional": resource.conditional,
            "controls": controls, "evidence_ids": [ref],
        })
        policy_edges = []
        for idx, statement in enumerate(statements):
            edge_id = "IAM-" + digest(canonical([resource_id, idx]))
            if len(edges) + len(policy_edges) >= 12000:
                raise ValueError("IAM edge limit reached. Narrow the review scope")
            policy_edges.append({"edge_id": edge_id, "resource_id": resource_id, "ordinal": idx,
                                 **statement, "evidence_ids": [ref]})
            if (statement["condition"] != "unconditional" or statement["effect"] == "unknown"
                    or any(statement[key] in {"unknown", "excluded"}
                           for key in ("action_scope", "resource_scope", "principal_scope"))):
                gaps.add("One or more IAM selectors, conditions or role permissions need separate review.")
        edges.extend(policy_edges)
        if not resource.conditional:
            findings.extend(posture_findings(resource_id, controls, ref))
            findings.extend(iam_findings(resource_id, policy_edges, ref))
    return {
        "resources": sorted(inventory, key=lambda row: row["resource_id"]),
        "edges": sorted(edges, key=lambda row: (row["resource_id"], row["ordinal"])),
        "findings": sorted(findings, key=lambda row: row["finding_id"]),
        "gaps": sorted(gaps), "artifact_ref": artifact_ref,
    }


def snapshot_state(snapshot):
    rows = {
        row["resource_id"]: {
            "resource_type": row["resource_type"], "conditional": row["conditional"], "controls": row["controls"],
            "iam_statement_ids": [], "finding_rules": [],
        }
        for row in snapshot["resources"]
    }
    for row in snapshot["edges"]:
        statement = {k: v for k, v in row.items() if k not in {"edge_id", "resource_id", "evidence_ids", "ordinal"}}
        rows[row["resource_id"]]["iam_statement_ids"].append(digest(canonical(statement)))
    for row in snapshot["findings"]:
        rows[row["resource_id"]]["finding_rules"].append(row["rule"])
    for row in rows.values():
        row["iam_statement_ids"].sort()
        row["finding_rules"].sort()
    return rows


def compare(before, after):
    old, new = snapshot_state(before), snapshot_state(after)
    old_refs = {r["resource_id"]: r["evidence_ids"][0] for r in before["resources"]}
    new_refs = {r["resource_id"]: r["evidence_ids"][0] for r in after["resources"]}
    changes = []
    for resource_id in sorted(old.keys() | new.keys()):
        left, right = old.get(resource_id), new.get(resource_id)
        if left == right:
            continue
        prior_rules = Counter(left["finding_rules"]) if left else Counter()
        later_rules = Counter(right["finding_rules"]) if right else Counter()
        changes.append({
            "resource_id": resource_id, "status": "added" if left is None else "removed" if right is None else "changed",
            "before": left, "after": right,
            "added_finding_rules": sorted((later_rules - prior_rules).elements()),
            "removed_finding_rules": sorted((prior_rules - later_rules).elements()),
            "evidence_ids": [old_refs.get(resource_id, before["artifact_ref"]),
                             new_refs.get(resource_id, after["artifact_ref"])],
        })
    return changes


def claims(findings):
    return [{
        "claim_id": "C-" + f["finding_id"][2:], "claim_type": "configuration_observation",
        "verdict": "unknown" if f["rule"] == "POD-SECURITY" and f["severity"] == "info" else "observed",
        "finding_id": f["finding_id"], "evidence_ids": f["evidence_ids"],
        "confidence_rationale": "The observation describes a supplied declaration and its recorded coverage.",
        "reviewer": "flint-cloud-security",
    } for f in findings]
