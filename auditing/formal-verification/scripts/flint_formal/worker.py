"""Bounded worker for the built-in model checker and optional Z3 adapter."""

import itertools
import json
import sys
import time
from math import ceil

from .terms import BOOL, OPS, predicate

Z3_VERSION = "4.16.0"


def outcome(version, domain, violation, reason, example=None):
    return {"engine_version": version, "domain": domain, "violation": violation,
            "reason": reason, "assignment": example}


def enumerate_model(raw, assumptions, property_term, deadline):
    variables, bounds = raw["variables"], raw["bounds"]
    ranges = [(False, True) if sort == BOOL else range(bounds[name][0], bounds[name][1] + 1)
              for name, sort in variables.items()]
    feasible = False
    for row in itertools.product(*ranges):
        if time.monotonic() >= deadline:
            return outcome("1.0", "sat" if feasible else "unknown", "unknown", "enumeration-timeout")
        values = dict(zip(variables, row))
        if not all(assumption.evaluate(values) for assumption in assumptions):
            continue
        feasible = True
        if not property_term.evaluate(values):
            return outcome("1.0", "sat", "sat", "violation-found", values)
    if not feasible:
        return outcome("1.0", "unsat", "skipped", "infeasible-domain")
    return outcome("1.0", "sat", "unsat", "enumeration-exhausted")


def z3_term(z3, term, symbols):
    if term.op == "literal":
        return z3.BoolVal(term.args[0]) if term.sort == BOOL else z3.IntVal(term.args[0])
    if term.op == "variable":
        return symbols[term.args[0]]
    operation = {"not": z3.Not, "implies": z3.Implies, "and": z3.And, "or": z3.Or}.get(term.op)
    return (operation or OPS[term.op][0])(*(z3_term(z3, arg, symbols) for arg in term.args))


def z3_model(raw, assumptions, property_term, deadline):
    try:
        import z3
    except ImportError:
        return outcome(None, "skipped", "skipped", "z3-missing")
    version = z3.get_version_string()
    if version != Z3_VERSION:
        return outcome(version, "skipped", "skipped", "z3-version-unsupported")
    solver = z3.SolverFor("QF_LIA")
    solver.set(random_seed=0)
    variables = raw["variables"]
    symbols = {name: (z3.Bool if sort == BOOL else z3.Int)(f"v{idx}")
               for idx, (name, sort) in enumerate(variables.items())}
    solver.add(*(z3_term(z3, assumption, symbols) for assumption in assumptions))
    for name, (low, high) in raw["bounds"].items():
        solver.add(symbols[name] >= low, symbols[name] <= high)

    def check():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "unknown", "z3-timeout"
        solver.set(timeout=max(1, ceil(remaining * 1000)))
        result = str(solver.check())
        if result != "unknown":
            return result, None
        reason = solver.reason_unknown().lower()
        return result, "z3-timeout" if "timeout" in reason else "z3-unknown"

    domain, reason = check()
    if domain != "sat":
        return outcome(version, domain, "skipped", reason or "infeasible-domain")
    solver.add(z3.Not(z3_term(z3, property_term, symbols)))
    query, reason = check()
    if query != "sat":
        return outcome(version, domain, query, reason or "negated-property-unsatisfiable")
    witness = solver.model()
    values = {}
    for name, sort in variables.items():
        value = witness.eval(symbols[name], model_completion=True)
        values[name] = z3.is_true(value) if sort == BOOL else value.as_long()
    return outcome(version, domain, query, "violation-found", values)


def main():
    if sys.platform.startswith("linux"):
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        limit = min(n for n in (512 * 1024 * 1024, soft, hard) if n >= 0)
        resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
    raw = json.load(sys.stdin)
    deadline = time.monotonic() + raw["timeout_ms"] / 1000
    terms = [predicate(item, raw["variables"]) for item in raw["assumptions"]]
    property_term = predicate(raw["property"], raw["variables"])
    backend = enumerate_model if raw["engine"] == "enumerate" else z3_model
    print(json.dumps(backend(raw, terms, property_term, deadline), ensure_ascii=True, allow_nan=False))


if __name__ == "__main__":
    main()
