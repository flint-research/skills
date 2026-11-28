"""Evaluate configuration facts from fixed provider and resource adapters."""

import ipaddress

from .iam import policy_projection, scope, scope_id, strings
from .records import canonical, digest
from .source import mapping, sequence

AWS_POLICIES = {"aws_iam_policy", "aws_iam_role_policy", "aws_s3_bucket_policy",
                "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role"}
S3_BUCKETS = {"aws_s3_bucket", "AWS::S3::Bucket"}
S3_SETTINGS = {
    "aws_s3_bucket_acl", "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block",
    "aws_s3_bucket_server_side_encryption_configuration",
}
FIREWALLS = {
    "aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
    "AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress",
    "azurerm_network_security_rule", "azurerm_network_security_group", "google_compute_firewall",
}
SUPPORTED = AWS_POLICIES | S3_BUCKETS | S3_SETTINGS | FIREWALLS | {
    "aws_cloudtrail", "AWS::CloudTrail::Trail", "azurerm_storage_account", "google_storage_bucket",
    "google_storage_bucket_iam_member", "google_storage_bucket_iam_binding", "Namespace", "NetworkPolicy",
    "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding",
}
KUBERNETES_TYPES = {"Namespace", "NetworkPolicy", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}
SUPPORTED_FORMATS = {
    "terraform": {value for value in SUPPORTED if value.startswith(("aws_", "azurerm_", "google_"))},
    "cloudformation": {value for value in SUPPORTED if value.startswith("AWS::")},
    "kubernetes": KUBERNETES_TYPES,
    "aws-policy": {"AWS::IAM::Policy"},
}
ADMIN_PORTS = (22, 3389)


def boolean(value):
    return value if type(value) is bool else None


def acl(value):
    if not isinstance(value, str):
        return None
    if value in {"public-read", "public-read-write", "PublicRead", "PublicReadWrite"}:
        return "public"
    if value in {"authenticated-read", "AuthenticatedRead"}:
        return "authenticated"
    if value in {"private", "Private", "LogDeliveryWrite", "BucketOwnerRead", "BucketOwnerFullControl",
                 "log-delivery-write", "bucket-owner-read", "bucket-owner-full-control"}:
        return "restricted"
    return None


def public_block(value, names):
    states = [boolean(mapping(value).get(name)) for name in names]
    if all(state is True for state in states):
        return "enabled"
    if False in states:
        return "incomplete"
    return None


def s3(source_type, data):
    if source_type == "AWS::S3::Bucket":
        return {
            "storage_acl": acl(data.get("AccessControl")),
            "s3_public_access_block": public_block(
                data.get("PublicAccessBlockConfiguration"),
                ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"),
            ),
            "explicit_at_rest_encryption": encryption(
                mapping(data.get("BucketEncryption")).get("ServerSideEncryptionConfiguration"),
                "ServerSideEncryptionByDefault", "SSEAlgorithm",
            ),
        }
    if source_type in {"aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"}:
        return {"s3_public_access_block": public_block(
            data, ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"),
        )}
    if source_type == "aws_s3_bucket_acl":
        return {"storage_acl": acl(data.get("acl"))}
    if source_type == "aws_s3_bucket_server_side_encryption_configuration":
        return {"explicit_at_rest_encryption": encryption(data.get("rule"), "apply_server_side_encryption_by_default",
                                                          "sse_algorithm")}
    inline = sequence(data.get("server_side_encryption_configuration"))
    return {"storage_acl": acl(data.get("acl")), "explicit_at_rest_encryption": encryption(
        mapping(inline[0]).get("rule") if inline else None, "apply_server_side_encryption_by_default", "sse_algorithm",
    )}


def encryption(rules, defaults, algorithm):
    for rule in sequence(rules):
        settings = mapping(rule).get(defaults)
        if isinstance(settings, list):
            settings = settings[0] if settings else None
        if mapping(settings).get(algorithm) in ("AES256", "aws:kms", "aws:kms:dsse"):
            return True
    return None


def world(values, keywords=()):
    if not isinstance(values, list) or not values:
        return None
    unresolved = False
    for value in values:
        if not isinstance(value, str):
            unresolved = True
            continue
        if value in keywords:
            return True
        try:
            if ipaddress.ip_network(value, strict=False).prefixlen == 0:
                return True
        except (ValueError, TypeError):
            unresolved = True
    return None if unresolved else False


def aws_network(data, source_type):
    if source_type.startswith("AWS::"):
        cidrs = [data[key] for key in ("CidrIp", "CidrIpv6") if key in data]
        ports = (data.get("FromPort"), data.get("ToPort"))
        protocol = data.get("IpProtocol")
    else:
        cidrs = []
        for key in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
            if key in data:
                value = data[key]
                cidrs.extend(value if isinstance(value, list) else [value])
        ports = (data.get("from_port"), data.get("to_port"))
        protocol = data.get("ip_protocol", data.get("protocol"))
    if protocol in ("-1", -1, "all"):
        admin = True
    elif protocol in ("tcp", "6", 6) and all(type(port) is int for port in ports):
        admin = any(ports[0] <= port <= ports[1] for port in ADMIN_PORTS)
    elif protocol in ("udp", "icmp", "icmpv6", "17", "1", "58", 17, 1, 58):
        admin = False
    else:
        admin = None
    return world(cidrs), admin


def port_ranges(values):
    if not isinstance(values, list) or not values:
        return None
    unknown = False
    for value in values:
        if value == "*":
            return True
        if not isinstance(value, str) or len(value) > 11:
            unknown = True
            continue
        start, _, end = value.partition("-")
        if not start.isascii() or not start.isdigit() or (end and (not end.isascii() or not end.isdigit())):
            unknown = True
            continue
        if any(int(start) <= port <= int(end or start) for port in ADMIN_PORTS):
            return True
    return None if unknown else False


def any_known(values):
    if True in values:
        return True
    return False if values and all(value is False for value in values) else None


def conditional_admin(protocol, ports):
    if protocol in ("tcp", "Tcp", "TCP", "*", "all", "6"):
        return port_ranges(ports)
    return False if protocol in ("udp", "Udp", "UDP", "17", "icmp", "Icmp", "ICMP") else None


def firewall(source_type, data):
    states = []
    if source_type == "google_compute_firewall":
        if data.get("direction") == "EGRESS" or data.get("disabled") is True:
            return {"unrestricted_ingress": False, "unrestricted_admin_ingress": False}
        if data.get("direction") not in ("INGRESS",) or data.get("disabled") is not False:
            return {"unrestricted_ingress": None, "unrestricted_admin_ingress": None}
        broad = world(data.get("source_ranges"))
        for rule in sequence(data.get("allow")):
            rule = mapping(rule)
            protocol = rule.get("protocol")
            ports = rule.get("ports")
            admin = True if protocol in ("tcp", "6", "all") and ports == [] else conditional_admin(protocol, ports)
            states.append((broad, admin))
    elif source_type.startswith("azurerm_"):
        entries = sequence(data.get("security_rule")) if source_type.endswith("_group") else [data]
        for item in entries:
            rule = mapping(item)
            if rule.get("direction") == "Outbound" or rule.get("access") == "Deny":
                continue
            if rule.get("direction") != "Inbound" or rule.get("access") != "Allow":
                states.append((None, None))
                continue
            sources = rule.get("source_address_prefixes") or [rule.get("source_address_prefix")]
            ports = rule.get("destination_port_ranges") or [rule.get("destination_port_range")]
            states.append((world(sources, ("*", "Internet")), conditional_admin(rule.get("protocol"), ports)))
    else:
        if source_type == "aws_security_group_rule" and data.get("type") == "egress":
            return {"unrestricted_ingress": False, "unrestricted_admin_ingress": False}
        if source_type in {"aws_security_group", "AWS::EC2::SecurityGroup"}:
            rules = data.get("SecurityGroupIngress" if source_type.startswith("AWS::") else "ingress")
            states = [aws_network(mapping(rule), source_type) for rule in sequence(rules)]
        elif source_type != "aws_security_group_rule" or data.get("type") == "ingress":
            states = [aws_network(data, source_type)]
    return {
        "unrestricted_ingress": any_known([broad for broad, _ in states]),
        "unrestricted_admin_ingress": any_known([
            False if broad is False or admin is False else True if broad is True and admin is True else None
            for broad, admin in states
        ]),
    }


def permissions(resource_type, data):
    if resource_type in {"RoleBinding", "ClusterRoleBinding"}:
        role = mapping(data.get("roleRef"))
        binding = role.get("name")
        kind = role.get("kind")
        subjects = data.get("subjects")
        edges = []
        for value in sequence(subjects):
            subject = mapping(value)
            subject_kind, name = subject.get("kind"), subject.get("name")
            known = isinstance(name, str) and subject_kind in ("ServiceAccount", "User", "Group")
            broad = known and subject_kind == "Group" and name in ("system:authenticated", "system:unauthenticated")
            edges.append({
                "effect": "binding",
                "principal_scope": "public" if broad and name == "system:unauthenticated" else
                                   "authenticated" if broad else "named" if known else "unknown",
                "action_scope": "unknown",
                "resource_scope": "explicit" if isinstance(binding, str) and kind in ("Role", "ClusterRole") else "unknown",
                "condition": "unknown", "condition_id": None,
                "action_id": None,
                "resource_scope_id": digest(canonical([kind, binding])) if isinstance(binding, str) else None,
                "principal_id": digest(canonical([subject_kind, name, subject.get("namespace")])) if known else None,
                "shadowed_by_explicit_deny": None,
            })
        return {"iam_statements_read": isinstance(subjects, list)}, edges
    if resource_type in {"Role", "ClusterRole"}:
        rules = data.get("rules")
        edges = []
        for value in sequence(rules):
            rule = mapping(value)
            verbs = strings(rule.get("verbs"))
            targets = strings(rule.get("resources", rule.get("nonResourceURLs")))
            edges.append({
                "effect": "allow", "principal_scope": "implicit",
                "action_scope": scope(verbs), "resource_scope": scope(targets), "condition": "unknown", "condition_id": None,
                "action_id": scope_id(verbs),
                "resource_scope_id": digest(canonical([
                    sorted(targets), sorted(strings(rule.get("apiGroups")) or ()),
                    sorted(strings(rule.get("resourceNames")) or ()),
                ])) if targets is not None else None,
                "principal_id": None, "shadowed_by_explicit_deny": None,
            })
        return {"iam_statements_read": isinstance(rules, list)}, edges
    if resource_type.startswith("google_storage_bucket_iam_"):
        members = data.get("members") if resource_type.endswith("_binding") else [data.get("member")]
        role, condition = data.get("role"), data.get("condition", [])
        edges = []
        for member in sequence(members):
            principal_scope = "unknown"
            if isinstance(member, str):
                principal_scope = {"allUsers": "public", "allAuthenticatedUsers": "authenticated"}.get(member, "named")
            edges.append({
                "effect": "binding", "principal_scope": principal_scope, "action_scope": "unknown",
                "resource_scope": "explicit",
                "condition": "unconditional" if condition == [] else "conditional" if condition else "unknown",
                "condition_id": digest(canonical(condition)) if condition else None,
                "action_id": digest(canonical(role)) if isinstance(role, str) else None,
                "resource_scope_id": digest(canonical(data["bucket"])) if isinstance(data.get("bucket"), str) else None,
                "principal_id": digest(canonical(member)) if isinstance(member, str) else None,
                "shadowed_by_explicit_deny": None,
            })
        return {"iam_statements_read": isinstance(members, list)}, edges
    if resource_type == "AWS::IAM::Role":
        documents = [data.get("AssumeRolePolicyDocument")]
        documents.extend(mapping(p).get("PolicyDocument") for p in sequence(data.get("Policies")))
    else:
        documents = [data.get("PolicyDocument" if resource_type.startswith("AWS::") else "policy")]
    edges = []
    readable = True
    for doc in documents:
        known, statements = policy_projection(doc)
        edges.extend(statements)
        readable &= known
    return {"iam_statements_read": readable}, edges


def projection(resource):
    source_type, data = resource.source_type, resource.data
    if source_type in S3_BUCKETS | S3_SETTINGS:
        return s3(source_type, data), []
    if source_type in FIREWALLS:
        return firewall(source_type, data), []
    if source_type in AWS_POLICIES or source_type in {
        "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding",
        "google_storage_bucket_iam_member", "google_storage_bucket_iam_binding",
    }:
        return permissions(source_type, data)
    if source_type in {"aws_cloudtrail", "AWS::CloudTrail::Trail"}:
        return {"trail_logging": boolean(data.get("enable_logging" if source_type == "aws_cloudtrail" else "IsLogging"))}, []
    if source_type == "azurerm_storage_account":
        return {
            "anonymous_blob_access_configurable": boolean(data.get("allow_nested_items_to_be_public")),
            "storage_public_network": boolean(data.get("public_network_access_enabled")),
        }, []
    if source_type == "google_storage_bucket":
        prevention = data.get("public_access_prevention")
        return {
            "gcs_public_access_prevention": prevention if prevention in ("enforced", "inherited") else None,
            "gcs_uniform_bucket_access": boolean(data.get("uniform_bucket_level_access")),
        }, []
    if source_type == "Namespace":
        labels = mapping(mapping(data.get("metadata")).get("labels"))
        level = labels.get("pod-security.kubernetes.io/enforce")
        return {"pod_security_enforce": level if level in ("privileged", "baseline", "restricted") else None}, []
    if source_type == "NetworkPolicy":
        spec = mapping(data.get("spec"))
        policy_types = spec.get("policyTypes")
        if not isinstance(spec.get("podSelector"), dict) or (
            policy_types is not None and not isinstance(policy_types, list)
        ):
            return dict.fromkeys(("network_policy_applies_ingress", "network_policy_applies_egress")), []
        if policy_types:
            return {
                "network_policy_applies_ingress": "Ingress" in policy_types,
                "network_policy_applies_egress": "Egress" in policy_types,
            }, []
        egress = spec.get("egress", [])
        return {
            "network_policy_applies_ingress": True,
            "network_policy_applies_egress": bool(egress) if isinstance(egress, list) else None,
        }, []
