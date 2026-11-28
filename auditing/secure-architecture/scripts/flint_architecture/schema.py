"""Check the keywords used by the bundled design schema."""

import json
import re
from pathlib import Path

PATH = Path(__file__).resolve().parents[2] / "schemas" / "design-1.0.json"
TYPES = {"object": dict, "array": list, "integer": int, "boolean": bool, "string": str, "null": type(None)}


def validate(value, rule, definitions, path):
    if "$ref" in rule:
        validate(value, definitions[rule["$ref"].rsplit("/", 1)[-1]], definitions, path)
        return
    if "anyOf" in rule:
        for choice in rule["anyOf"]:
            try:
                validate(value, choice, definitions, path)
                return
            except ValueError:
                continue
        raise ValueError(f"design {path} has the wrong value or type")
    if "type" in rule and type(value) is not TYPES[rule["type"]]:
        raise ValueError(f"design {path} has the wrong JSON type")
    if ("enum" in rule and value not in rule["enum"]) or ("const" in rule and value != rule["const"]):
        raise ValueError(f"design {path} has an unsupported value")
    if type(value) is dict:
        fields = rule.get("properties", {})
        if set(rule.get("required", ())) - value.keys():
            raise ValueError(f"design {path} is missing required fields")
        if rule.get("additionalProperties") is False and value.keys() - fields.keys():
            raise ValueError(f"design {path} contains unexpected fields")
        for name in fields.keys() & value.keys():
            validate(value[name], fields[name], definitions, f"{path}/{name}")
    if type(value) is list:
        if not rule.get("minItems", 0) <= len(value) <= rule.get("maxItems", len(value)):
            raise ValueError(f"design {path} exceeds its item limits")
        if "items" in rule:
            for i, entry in enumerate(value):
                validate(entry, rule["items"], definitions, f"{path}/{i}")
        if rule.get("uniqueItems") and len(set(value)) != len(value):
            raise ValueError(f"design {path} contains duplicate entries")
    if type(value) is str:
        if not rule.get("minLength", 0) <= len(value) <= rule.get("maxLength", len(value)) or not value.strip():
            raise ValueError(f"design {path} must be bounded, nonempty text")
        if "pattern" in rule and re.fullmatch(rule["pattern"], value, re.ASCII) is None:
            raise ValueError(f"design {path} has an invalid identifier")
        if any(ord(c) < 32 and c not in "\n\t" or 0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise ValueError(f"design {path} contains an invalid character")
    if type(value) is int and value < rule.get("minimum", value):
        raise ValueError(f"design {path} is outside the permitted range")


def check(value):
    schema = json.loads(PATH.read_text(encoding="utf-8"))
    validate(value, schema, schema["$defs"], "$")
