"""Normalize supported JSON artifacts without resolving external references."""

import re
from dataclasses import dataclass

from .records import canonical, digest

MAX_RESOURCES = 2000


def mapping(value):
    return value if isinstance(value, dict) else {}


def sequence(value):
    return value if isinstance(value, list) else []


@dataclass(frozen=True)
class Resource:
    identity: tuple
    source_type: str
    data: dict
    location: str
    conditional: bool = False

    def resource_id(self, format_name):
        return "RES-" + digest(canonical([format_name, self.identity]))


def masked(value, unknown, sensitive):
    if unknown is True or sensitive is True:
        return None
    if isinstance(value, dict):
        pending = mapping(unknown)
        private = mapping(sensitive)
        return {
            key: masked(value.get(key), pending.get(key), private.get(key))
            for key in value.keys() | pending.keys() | private.keys()
        }
    if isinstance(value, list):
        pending = sequence(unknown)
        private = sequence(sensitive)
        return [
            masked(item, pending[idx] if idx < len(pending) else False, private[idx] if idx < len(private) else False)
            for idx, item in enumerate(value)
        ]
    return value


def terraform_entries(items, location):
    if not isinstance(items, list):
        raise ValueError("Terraform resource collection must be an array")
    for idx, item in enumerate(items):
        if not isinstance(item, dict) or item.get("mode") not in ("managed", "data", "ephemeral"):
            raise ValueError("Terraform resource lacks a recognized mode")
        if item["mode"] != "managed" or item.get("deposed"):
            continue
        address, source_type = item.get("address"), item.get("type")
        if not isinstance(address, str) or not address or not isinstance(source_type, str) or not source_type:
            raise ValueError("Terraform managed resource lacks its address or type")
        yield address, item, f"{location}/{idx}"


def terraform_snapshot(module, location, depth=0):
    if depth > 40 or not isinstance(module, dict):
        raise ValueError("Terraform module tree is invalid or too deep")
    yield from terraform_entries(module.get("resources", []), f"{location}/resources")
    children = module.get("child_modules", [])
    if not isinstance(children, list):
        raise ValueError("Terraform child_modules must be an array")
    for idx, child in enumerate(children):
        yield from terraform_snapshot(child, f"{location}/child_modules/{idx}", depth + 1)


def terraform_resources(doc, gaps):
    version = doc.get("format_version")
    if not isinstance(version, str) or not re.fullmatch(r"1[.][0-9]+", version):
        raise ValueError("Terraform JSON format version 1.x is required")
    gaps.add("Terraform module expressions, providers, remote data and unknown values are not resolved.")
    if doc.get("complete") is False or doc.get("deferred_changes"):
        gaps.add("Terraform reports an incomplete plan or deferred changes.")
    if doc.get("errored") is True:
        gaps.add("Terraform reports an errored plan.")
    snapshot = "planned_values" if "planned_values" in doc else "values"
    values = mapping(doc.get(snapshot))
    if "root_module" not in values and "resource_changes" not in doc:
        raise ValueError("Terraform JSON lacks a state or plan resource collection")
    planned = {}
    for address, item, location in terraform_snapshot(values.get("root_module", {}), f"/{snapshot}/root_module"):
        if address in planned:
            raise ValueError("Terraform snapshot has a duplicate resource address")
        if len(planned) >= MAX_RESOURCES:
            raise ValueError("Terraform resource count exceeds the review limit")
        planned[address] = (item, location)
    seen = set()
    for address, item, location in terraform_entries(doc.get("resource_changes", []), "/resource_changes"):
        if address in seen:
            raise ValueError("Terraform plan has a duplicate resource address")
        if len(seen) >= MAX_RESOURCES:
            raise ValueError("Terraform resource count exceeds the review limit")
        seen.add(address)
        snapshot_entry = planned.pop(address, ({}, ""))[0]
        change = item.get("change")
        if not isinstance(change, dict) or not isinstance(change.get("actions"), list) or not change["actions"]:
            raise ValueError("Terraform resource change lacks an action list")
        if change["actions"] in (["delete"], ["forget"]):
            continue
        value = masked(change.get("after"), change.get("after_unknown"), change.get("after_sensitive"))
        mask = snapshot_entry.get("sensitive_values")
        if mask is not None:
            value = masked(value, None, mask)
        yield Resource((address,), item["type"], mapping(value), location)
    for address, (item, location) in planned.items():
        value = masked(item.get("values"), None, item.get("sensitive_values"))
        yield Resource((address,), item["type"], mapping(value), location)


def cloudformation_resources(doc, gaps):
    entries = doc.get("Resources")
    if not isinstance(entries, dict):
        raise ValueError("CloudFormation JSON requires a Resources object")
    gaps.add("CloudFormation intrinsics, transforms and nested stacks are not resolved.")
    for idx, (key, entry) in enumerate(entries.items()):
        item = mapping(entry)
        source_type = item.get("Type")
        if not isinstance(source_type, str):
            raise ValueError("CloudFormation resource lacks its Type")
        conditional = "Condition" in item or "Transform" in doc
        yield Resource((key,), source_type, mapping(item.get("Properties")), f"/Resources@{idx}", conditional)


def kubernetes_resources(doc, gaps, default_namespace):
    gaps.add("Kubernetes admission, RBAC aggregation, CNI and live object state are not evaluated.")
    if isinstance(doc, list):
        entries, prefix = doc, ""
    elif mapping(doc).get("kind") == "List":
        entries, prefix = doc.get("items"), "/items"
        if not isinstance(entries, list):
            raise ValueError("Kubernetes List requires an items array")
    else:
        entries, prefix = [doc], None
    for idx, entry in enumerate(entries):
        item = mapping(entry)
        version, kind = item.get("apiVersion"), item.get("kind")
        metadata = mapping(item.get("metadata"))
        name = metadata.get("name")
        if not all(isinstance(value, str) and value for value in (version, kind, name)):
            raise ValueError("Kubernetes object requires apiVersion, kind and metadata.name")
        group = version.split("/")[0] if "/" in version else ""
        cluster_kinds = {"Namespace", "ClusterRole", "ClusterRoleBinding", "Node", "PersistentVolume",
                         "CustomResourceDefinition", "StorageClass"}
        namespace = "" if kind in cluster_kinds else metadata.get("namespace", default_namespace)
        if not isinstance(namespace, str):
            raise ValueError("Kubernetes metadata.namespace must be a string")
        source_type = {
            "v1": {"Namespace"},
            "networking.k8s.io/v1": {"NetworkPolicy"},
            "rbac.authorization.k8s.io/v1": {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"},
        }
        location = "" if prefix is None else f"{prefix}/{idx}"
        yield Resource((group, kind, namespace, name), kind if kind in source_type.get(version, ()) else "", item, location)


def resources(doc, format_name, gaps, default_namespace):
    if format_name == "kubernetes":
        source = kubernetes_resources(doc, gaps, default_namespace)
    elif not isinstance(doc, dict):
        raise ValueError("input format requires a JSON object")
    elif format_name == "terraform":
        source = terraform_resources(doc, gaps)
    elif format_name == "cloudformation":
        source = cloudformation_resources(doc, gaps)
    else:
        if not isinstance(doc.get("Statement"), (list, dict)):
            raise ValueError("AWS policy JSON requires a Statement object or array")
        gaps.add("The supplied policy has no attached principal, policy layer or service context.")
        source = [Resource(("policy",), "AWS::IAM::Policy", {"PolicyDocument": doc}, "")]
    seen = set()
    for resource in source:
        resource_id = resource.resource_id(format_name)
        if resource_id in seen:
            raise ValueError("input contains duplicate resource identities")
        if len(seen) >= MAX_RESOURCES:
            raise ValueError("resource count exceeds the review limit")
        seen.add(resource_id)
        yield resource_id, resource
