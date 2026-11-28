"""Typed, bounded quantifier-free linear integer and Boolean expressions."""

import operator
from dataclasses import dataclass

INT = "int"
BOOL = "bool"
MAX_LITERAL = 10**9

OPS = {
    "add": (operator.add, (INT, INT), INT), "sub": (operator.sub, (INT, INT), INT),
    "scale": (operator.mul, (INT, INT), INT), "neg": (operator.neg, (INT,), INT),
    "lt": (operator.lt, (INT, INT), BOOL), "le": (operator.le, (INT, INT), BOOL),
    "gt": (operator.gt, (INT, INT), BOOL), "ge": (operator.ge, (INT, INT), BOOL),
    "eq": (operator.eq, None, BOOL), "ne": (operator.ne, None, BOOL),
    "and": (operator.and_, (BOOL, BOOL), BOOL), "or": (operator.or_, (BOOL, BOOL), BOOL),
    "not": (operator.not_, (BOOL,), BOOL), "implies": (lambda a, b: not a or b, (BOOL, BOOL), BOOL),
}


class Unsupported(ValueError):
    """The expression is outside the supported theory."""


@dataclass(frozen=True, slots=True)
class Term:
    op: str
    args: tuple
    sort: str

    def evaluate(self, assignment):
        if self.op == "literal":
            return self.args[0]
        if self.op == "variable":
            return assignment[self.args[0]]
        return OPS[self.op][0](*(arg.evaluate(assignment) for arg in self.args))


def predicate(value, variables):
    nodes = 0
    unsupported = []

    def read(item, depth):
        nonlocal nodes
        nodes += 1
        if depth > 24 or nodes > 200:
            raise ValueError("predicate exceeds the depth or node limit")
        if type(item) is bool:
            return Term("literal", (item,), BOOL)
        if type(item) is int and abs(item) <= MAX_LITERAL:
            return Term("literal", (item,), INT)
        if not isinstance(item, dict):
            raise ValueError("predicate contains an invalid atom")
        if item.keys() == {"var"}:
            name = item["var"]
            if not isinstance(name, str) or name not in variables:
                raise ValueError("predicate references an undeclared variable")
            return Term("variable", (name,), variables[name])
        if item.keys() != {"op", "args"} or not isinstance(item["op"], str) or not isinstance(item["args"], list):
            raise ValueError("predicate operation requires op and args")
        name = item["op"]
        if not name or len(name) > 64:
            raise ValueError("predicate operation name has an invalid length")
        args = tuple(read(arg, depth + 1) for arg in item["args"])
        if name not in OPS:
            unsupported.append("predicate uses an operation outside the supported theory")
            return Term("unsupported", (), "unknown")
        _, inputs, result = OPS[name]
        arity = len(inputs) if inputs is not None else 2
        if len(args) != arity:
            raise ValueError("predicate operation has the wrong arity")
        if name == "scale" and type(item["args"][0]) is not int:
            unsupported.append("scale requires a literal integer coefficient")
            return Term("unsupported", (), "unknown")
        if any(arg.sort == "unknown" for arg in args):
            return Term("unsupported", (), "unknown")
        sorts = tuple(arg.sort for arg in args)
        if (inputs is None and sorts[0] != sorts[1]) or (inputs is not None and inputs != sorts):
            raise ValueError("predicate operation has incompatible sorts")
        return Term(name, args, result)

    term = read(value, 0)
    if unsupported:
        raise Unsupported(unsupported[0])
    if term.sort != BOOL:
        raise ValueError("a property or assumption must have Boolean sort")
    return term
