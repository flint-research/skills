"""Project declared IAM statements and recognize a narrow explicit-deny case."""

import json
import re
from dataclasses import dataclass

from .records import canonical, digest, finite_float, invalid_number, unique
from .source import mapping

ACTION = re.compile(r"(?:[a-z0-9-]+:[a-z0-9*?]+|\*)", re.IGNORECASE | re.ASCII)
MAX_STATEMENTS = 160


def strings(value):
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not values:
        return None
    if any(not isinstance(item, str) or not item or "${" in item or "&{" in item for item in values):
        return None
    return frozenset(values)


def scope(values, excluded=False):
    if values is None:
        return "unknown"
    if excluded:
        return "excluded"
    if any("*" in v or "?" in v for v in values):
        return "wildcard"
    return "explicit"


def principal(statement):
    if "NotPrincipal" in statement:
        return "unknown" if "Principal" in statement else "excluded"
    if "Principal" not in statement:
        return "implicit"
    value = statement["Principal"]
    if value == "*":
        return "public"
    allowed = {"AWS", "Federated", "Service", "CanonicalUser"}
    if not isinstance(value, dict) or not value or value.keys() - allowed:
        return "unknown"
    groups = {key: strings(group) for key, group in value.items()}
    if any(group is None for group in groups.values()):
        return "unknown"
    if groups == {"AWS": frozenset({"*"})}:
        return "public"
    if any("*" in item or "?" in item for group in groups.values() for item in group):
        return "unknown"
    return "named"


@dataclass(frozen=True)
class Statement:
    effect: str
    action: frozenset | None
    resource: frozenset | None
    principal_kind: str
    selector: bytes | None
    condition: str
    condition_id: str | None
    excluded_action: bool
    excluded_resource: bool

    @property
    def comparable(self):
        return (
            self.condition == "unconditional"
            and self.principal_kind in {"implicit", "named", "public"}
            and self.action is not None and self.resource is not None
            and not self.excluded_action and not self.excluded_resource
        )

    def projection(self):
        return {
            "effect": self.effect,
            "action_scope": scope(self.action, self.excluded_action),
            "resource_scope": scope(self.resource, self.excluded_resource),
            "principal_scope": self.principal_kind,
            "condition": self.condition,
            "condition_id": self.condition_id,
            "action_id": scope_id(self.action),
            "resource_scope_id": scope_id(self.resource),
            "principal_id": digest(self.selector) if self.selector is not None else None,
        }


def scope_id(values):
    return digest(canonical(sorted(values))) if values is not None else None


def parse_statement(value):
    item = mapping(value)
    effect = {"Allow": "allow", "Deny": "deny"}
    raw_effect = item.get("Effect")
    action_excluded, resource_excluded = "NotAction" in item, "NotResource" in item
    actions = strings(item.get("NotAction" if action_excluded else "Action"))
    if actions is not None:
        actions = frozenset(action.lower() for action in actions) if all(ACTION.fullmatch(a) for a in actions) else None
    if action_excluded and "Action" in item:
        actions = None
    resources = strings(item.get("NotResource" if resource_excluded else "Resource"))
    if resource_excluded and "Resource" in item:
        resources = None
    principal_kind = principal(item)
    if principal_kind == "implicit":
        selector = b"implicit"
    elif principal_kind == "public":
        selector = canonical(item["Principal"])
    elif principal_kind == "named":
        selector = canonical({key: sorted(strings(value)) for key, value in item["Principal"].items()})
    else:
        selector = None
    condition = "unconditional" if "Condition" not in item else "conditional"
    if not isinstance(value, dict) or ("Condition" in item and not mapping(item["Condition"])):
        condition = "unknown"
    condition_id = digest(canonical(item["Condition"])) if condition == "conditional" else None
    return Statement(effect.get(raw_effect, "unknown") if isinstance(raw_effect, str) else "unknown",
                     actions, resources, principal_kind, selector, condition, condition_id, action_excluded, resource_excluded)


def covers(deny, allow):
    return (
        deny.comparable and allow.comparable
        and deny.selector == allow.selector
        and ("*" in deny.action or allow.action <= deny.action)
        and ("*" in deny.resource or allow.resource <= deny.resource)
    )


def policy_projection(value):
    if isinstance(value, str):
        try:
            value = json.loads(value, object_pairs_hook=unique, parse_constant=invalid_number, parse_float=finite_float)
        except (ValueError, RecursionError):
            return False, []
    raw = mapping(value).get("Statement")
    entries = [raw] if isinstance(raw, dict) else raw
    if not isinstance(entries, list) or len(entries) > MAX_STATEMENTS:
        return False, []
    statements = [parse_statement(entry) for entry in entries]
    # Subset checks compare complete literal tokens or the global wildcard only.
    # They never interpret pattern containment or conditions.
    denies = [stmt for stmt in statements if stmt.effect == "deny" and stmt.comparable]
    result = []
    for stmt in statements:
        row = stmt.projection()
        row["shadowed_by_explicit_deny"] = (
            True if stmt.effect == "allow" and any(covers(deny, stmt) for deny in denies) else None
        )
        result.append(row)
    return True, result
