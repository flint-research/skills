"""Validate the model contract and prepare independently replayable obligations."""

import re
from dataclasses import dataclass
from math import prod

from . import SCHEMA_VERSION
from .terms import BOOL, INT, MAX_LITERAL, Term, Unsupported, predicate

NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,47}", re.ASCII)
MAX_ASSIGNMENTS = 100_000


def fields(value, names):
    if not isinstance(value, dict) or value.keys() != set(names):
        raise ValueError("model object has missing or unrecognized fields")


def text(value, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError("model requires a nonempty, bounded description or path")
    if any(ord(c) < 32 and c not in "\n\t" or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError("model text contains an invalid character")


def records(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError("model record count exceeds its limit")
    return value


def identifier(value):
    if not isinstance(value, str) or NAME.fullmatch(value) is None:
        raise ValueError("model identifier is invalid")
    return value


def source_map(source):
    fields(source, ("path", "line_start", "line_end"))
    text(source["path"], 320)
    start, end = source["line_start"], source["line_end"]
    if type(start) is not int or type(end) is not int or not 1 <= start <= end:
        raise ValueError("source mapping needs an ascending one-based line range")


@dataclass(frozen=True)
class Declaration:
    data: dict
    term: Term | None
    unsupported: str | None


def parse_records(values, variables, *, assumption):
    names = ("id", "justification", "predicate") if assumption else ("id", "description", "predicate", "source")
    mapped, ids = [], set()
    for item in values:
        fields(item, names)
        item_id = identifier(item["id"])
        if item_id in ids:
            raise ValueError("model contains duplicate declaration identifiers")
        ids.add(item_id)
        text(item[names[1]], 2000)
        if not assumption:
            source_map(item["source"])
        try:
            mapped.append(Declaration(item, predicate(item["predicate"], variables), None))
        except Unsupported as error:
            mapped.append(Declaration(item, None, str(error)))
    return mapped


def domain_size(variables, bounds):
    if any(sort == INT and name not in bounds for name, sort in variables.items()):
        return None
    return prod(2 if sort == BOOL else bounds[name][1] - bounds[name][0] + 1 for name, sort in variables.items())


@dataclass(frozen=True)
class Model:
    abstraction: str
    variables: dict
    bounds: dict
    assumptions: list
    properties: list

    def blocker(self, prop, engine):
        if any(item.unsupported for item in self.assumptions):
            return "a supplied assumption is outside the supported theory"
        if prop.unsupported:
            return prop.unsupported
        if engine == "enumerate":
            size = domain_size(self.variables, self.bounds)
            if size is None:
                return "enumeration requires explicit bounds for every integer variable"
            if size > MAX_ASSIGNMENTS:
                return "finite domain exceeds the enumeration limit"
        return None

    def obligation(self, prop, engine, timeout_ms):
        return {
            "variables": self.variables, "bounds": self.bounds,
            "assumptions": [a.data["predicate"] for a in self.assumptions],
            "property": prop.data["predicate"], "engine": engine, "timeout_ms": timeout_ms,
        }

    def validates_counterexample(self, prop, values):
        if not isinstance(values, dict) or values.keys() != self.variables.keys():
            return False
        for name, sort in self.variables.items():
            if type(values[name]) is not (bool if sort == BOOL else int):
                return False
            if name in self.bounds:
                low, high = self.bounds[name]
                if not low <= values[name] <= high:
                    return False
        return all(a.term.evaluate(values) is True for a in self.assumptions) and prop.term.evaluate(values) is False


def parse(data):
    fields(data, ("schema_version", "abstraction", "variables", "bounds", "assumptions", "properties"))
    if data["schema_version"] != SCHEMA_VERSION:
        raise ValueError("model schema version is unsupported")
    text(data["abstraction"], 4000)
    raw_variables = data["variables"]
    if not isinstance(raw_variables, dict) or len(raw_variables) > 16:
        raise ValueError("model variables must be an object with at most 16 entries")
    variables = {}
    for name, sort in sorted(raw_variables.items()):
        identifier(name)
        if sort not in (INT, BOOL):
            raise ValueError("model variable sort must be int or bool")
        variables[name] = sort
    raw_bounds = data["bounds"]
    if not isinstance(raw_bounds, dict):
        raise ValueError("model bounds must be an object")
    bounds = {}
    for name, value in sorted(raw_bounds.items()):
        if variables.get(name) != INT:
            raise ValueError("a bound must name a declared integer variable")
        if not isinstance(value, list) or len(value) != 2 or any(type(n) is not int for n in value):
            raise ValueError("a bound needs two integer endpoints")
        low, high = value
        if not -MAX_LITERAL <= low <= high <= MAX_LITERAL:
            raise ValueError("bound endpoints are inverted or out of range")
        bounds[name] = (low, high)
    assumptions = parse_records(records(data["assumptions"], 24), variables, assumption=True)
    properties = parse_records(records(data["properties"], 8), variables, assumption=False)
    if not properties:
        raise ValueError("model requires at least one property")
    return Model(data["abstraction"], variables, bounds, assumptions, properties)
