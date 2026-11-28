"""Compare contract declarations with supplied API control evidence."""

from __future__ import annotations

from . import SCHEMA_VERSION
from .contracts import endpoint_id, endpoint_key
from .records import canonical, digest

REST = "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html"
TOP10 = "https://owasp.org/API-Security/editions/2023/en/"
OPENAPI = "https://spec.openapis.org/oas/v3.1.2.html"
RULES = {
    "policy-missing": ("Document expected callers and applicable API controls.", "medium", TOP10),
    "access-unknown": ("Confirm whether access is public, authenticated or restricted to privileged callers.", "medium", REST),
    "authentication-contract-mismatch": ("Align the contract's authentication declaration with the intended access policy.", "high", OPENAPI),
    "authentication-unresolved": ("Resolve declared security schemes or document how the GraphQL entry point authenticates callers.", "medium", OPENAPI),
    "query-credentials": ("Keep credentials out of URLs. Use a documented alternative suitable for the API.", "high", REST),
    "insecure-transport-declared": ("Review the declared transport and use HTTPS for operations carrying protected data.", "high", REST),
    "schema-incomplete": ("Resolve scoped request and response schema declarations locally and verify handling.", "medium", OPENAPI),
    "schema-contradiction": ("Reconcile contradictory request bounds and confirm the intended constraints.", "medium", OPENAPI),
    "route-contract-unresolved": ("Resolve the contracted path item locally and reconcile the lexical route.", "medium", OPENAPI),
    "route-undocumented": ("Reconcile this lexical registration with the published contract and intended scope.", "medium", TOP10),
    "route-policy-only": ("Map this policy entry to its contract and source registration.", "medium", TOP10),
    "authentication": ("Confirm that the application binds requests to the intended authenticated identity.", "high", REST),
    "function_authorization": ("Confirm operation-level permission checks for the intended caller roles.", "high", TOP10),
    "object_authorization": ("Confirm object or tenant ownership enforcement at the handler boundary.", "high", TOP10),
    "object-scope-unknown": ("Determine which resources are scoped to callers or tenants.", "medium", TOP10),
    "property_authorization": ("Confirm read and write permissions for intended properties.", "high", TOP10),
    "property-policy-unknown": ("Document which input and response properties need authorization.", "medium", TOP10),
    "input_validation": ("Validate request content and bounds at the application boundary.", "medium", REST),
    "resource_limits": ("Define resource limits appropriate for the operation and verify their enforcement.", "medium", TOP10),
    "safe_errors": ("Use bounded error responses and keep sensitive context in protected diagnostics.", "medium", REST),
    "outbound_destination_control": ("Constrain outbound destinations and validate the documented policy.", "high", TOP10),
    "outbound-policy-unknown": ("Identify whether the operation performs outbound requests requiring destination controls.", "medium", TOP10),
}
REGRESSION = {
    "authentication-contract-mismatch": "Check that the documented authentication requirement matches the application policy in a local fixture.",
    "authentication": "In a local mock, confirm valid fixture identities are recognized and unauthenticated requests are denied where required.",
    "object_authorization": "Use local mock identities to verify permitted object access and denial outside the intended ownership scope.",
    "function_authorization": "In a local mock, confirm that only roles with permission can perform the operation.",
    "property_authorization": "Check that the local fixture reads and writes only fields permitted for the test role.",
    "input_validation": "Check ordinary valid inputs and representative schema boundary cases in the local fixture.",
    "schema-contradiction": "Check that representative valid fixture inputs conform to the corrected bounds.",
    "resource_limits": "Confirm configured limits using controlled synthetic workloads and verify graceful rejection.",
    "safe_errors": "Verify that synthetic error responses contain approved fields and omit private diagnostics.",
    "outbound_destination_control": "Use mock destinations to confirm that the local policy permits only approved destinations.",
}
DEFAULT_CHECK = "Confirm the documented control using synthetic inputs in an approved local test environment."


def policies(doc, sha, book, sources):
    seen = {}
    for i, item in enumerate(doc["operations"]):
        key = endpoint_key(item["method"], item["route"])
        if key in seen:
            raise ValueError("duplicate policy operation")
        ids = [book.add("input:policy", sha, {"json_pointer": f"/operations/{i}"}, "Supplied operation policy")]
        if item["source"] is not None:
            ids.append(sources.citation(item["source"]))
        seen[key] = {k: v for k, v in item.items() if k not in ("source", "method", "route")}
        seen[key]["evidence_ids"] = ids
    return seen


class Review:
    def __init__(self, contract, sources, policy):
        self.contract, self.sources, self.policy = contract, sources, policy
        self.findings = []

    def finding(self, rule, endpoint, verdict, refs):
        action, priority, reference = RULES[rule]
        eid = endpoint["endpoint_id"]
        self.findings.append({
            "claim_id": "APIR-" + digest(canonical([rule, eid]))[:16],
            "claim_type": rule, "endpoint_id": eid, "verdict": verdict, "priority": priority,
            "reference": reference, "remediation": action, "regression_check": REGRESSION.get(rule, DEFAULT_CHECK),
            "confidence_rationale": "Compared scoped declarations or lexical source. Runtime behavior is unverified.",
            "evidence_ids": sorted(set(refs)), "reviewer_record": None,
        })

    def _control(self, name, endpoint, policy, refs):
        value = policy["controls"][name]
        if value is not True:
            self.finding(name, endpoint, "unknown" if value is None else "observed", refs)

    def _check(self, endpoint, declared, code, policy):
        refs = endpoint["evidence_ids"]
        if code and not declared and self.contract.format == "openapi":
            if endpoint["route"] in self.contract.unresolved_paths:
                self.finding("route-contract-unresolved", endpoint, "unknown", refs)
            else:
                self.finding("route-undocumented", endpoint, "observed", refs)
        if policy and not declared and not code:
            self.finding("route-policy-only", endpoint, "unknown", refs)
        if declared:
            if declared["query_api_key"]:
                self.finding("query-credentials", endpoint, "observed", refs)
            if "http" in declared["transport_schemes"]:
                self.finding("insecure-transport-declared", endpoint, "observed", refs)
            if declared["schema_partial"] or declared["response_schema_partial"]:
                self.finding("schema-incomplete", endpoint, "unknown", refs)
            if declared["schema_contradictions"]:
                self.finding("schema-contradiction", endpoint, "observed", refs)
        if not policy:
            self.finding("policy-missing", endpoint, "unknown", refs)
            return
        access = policy["access"]
        if access == "unknown":
            self.finding("access-unknown", endpoint, "unknown", refs)
        if access in ("authenticated", "privileged"):
            declaration = declared["authentication"] if declared else "unresolved"
            if declaration in ("none-declared", "anonymous-option"):
                self.finding("authentication-contract-mismatch", endpoint, "observed", refs)
            elif declaration == "unresolved":
                self.finding("authentication-unresolved", endpoint, "unknown", refs)
            self._control("authentication", endpoint, policy, refs)
        if access == "privileged":
            self._control("function_authorization", endpoint, policy, refs)
        scope = policy["object_scope"]
        if scope in ("tenant", "object"):
            self._control("object_authorization", endpoint, policy, refs)
        elif scope == "unknown":
            self.finding("object-scope-unknown", endpoint, "unknown", refs)
        for field, control, missing in (
            ("property_controls_required", "property_authorization", "property-policy-unknown"),
            ("outbound_requests", "outbound_destination_control", "outbound-policy-unknown"),
        ):
            value = policy[field]
            if value is True:
                self._control(control, endpoint, policy, refs)
            elif value is None:
                self.finding(missing, endpoint, "unknown", refs)
        for name in ("input_validation", "resource_limits", "safe_errors"):
            self._control(name, endpoint, policy, refs)

    def run(self):
        endpoints, matrix = [], []
        keys = self.contract.rows.keys() | self.sources.routes.keys() | self.policy.keys()
        if len(keys) > 3072:
            raise ValueError("merged operation limit reached")
        for key in sorted(keys):
            contract = self.contract.rows.get(key)
            code = self.sources.routes.get(key)
            policy = self.policy.get(key)
            refs = {link for row in (contract, code, policy) if row for link in row["evidence_ids"]}
            if not contract and key[1] in self.contract.unresolved_paths:
                refs.add(self.contract.unresolved_paths[key[1]])
            if contract and contract["security_evidence_id"]:
                refs.add(contract["security_evidence_id"])
            endpoint = {"endpoint_id": endpoint_id(key), "method": key[0], "route": key[1],
                        "contract": contract, "source": code, "evidence_ids": sorted(refs)}
            endpoints.append(endpoint)
            matrix.append({"endpoint_id": endpoint["endpoint_id"], "policy": policy, "evidence_ids": sorted(refs)})
            self._check(endpoint, contract, code, policy)
        return {
            "endpoints.json": {"schema_version": SCHEMA_VERSION, "format": self.contract.format, "endpoints": endpoints},
            "authz-matrix.json": {"schema_version": SCHEMA_VERSION, "operations": matrix},
            "findings.json": {"schema_version": SCHEMA_VERSION,
                              "findings": sorted(self.findings, key=lambda r: (r["priority"] != "high", r["claim_id"]))},
        }
