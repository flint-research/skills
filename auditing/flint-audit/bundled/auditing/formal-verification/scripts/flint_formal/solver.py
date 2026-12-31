"""Run isolated solver workers and classify checked model results."""

import json
import os
import subprocess
import sys
from pathlib import Path

from .worker import outcome

SCRIPT_DIR = Path(__file__).resolve().parents[1]
BOOTSTRAP = "import runpy, sys; sys.path.insert(0, sys.argv[1]); runpy.run_module('flint_formal.worker', run_name='__main__')"
REASONS = {
    "enumeration-timeout", "z3-timeout", "worker-timeout", "worker-error", "z3-missing", "z3-version-unsupported",
    "z3-unknown", "violation-found", "infeasible-domain", "enumeration-exhausted", "negated-property-unsatisfiable",
}
QUERY_RESULTS = {"sat", "unsat", "skipped", "unknown"}


def solve(obligation):
    env = {"LC_ALL": "C"}
    if "SYSTEMROOT" in os.environ:  # Required by the Python runtime on Windows.
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", BOOTSTRAP, str(SCRIPT_DIR)],
            input=json.dumps(obligation), capture_output=True, text=True, encoding="utf-8",
            env=env, cwd=SCRIPT_DIR, timeout=obligation["timeout_ms"] / 1000,
        )
    except subprocess.TimeoutExpired:
        return outcome(None, "unknown", "unknown", "worker-timeout")
    except (OSError, UnicodeError):
        return outcome(None, "unknown", "unknown", "worker-error")
    failed = outcome(None, "unknown", "unknown", "worker-error")
    if result.returncode or len(result.stdout) > 64_000:
        return failed
    try:
        logged = json.loads(result.stdout)
        if (set(logged) != set(failed) or logged["domain"] not in QUERY_RESULTS
                or logged["violation"] not in QUERY_RESULTS or logged["reason"] not in REASONS
                or (logged["engine_version"] is not None
                    and (not isinstance(logged["engine_version"], str) or len(logged["engine_version"]) > 32))):
            return failed
    except (ValueError, TypeError, KeyError, RecursionError):
        return failed
    return logged


def classify(model, prop, result, blocker):
    domain, violation, reason = result["domain"], result["violation"], result["reason"]
    if blocker or reason in {"z3-missing", "z3-version-unsupported"}:
        return "unsupported", None
    if reason.endswith("-timeout"):
        return "timeout", None
    version = result["engine_version"]
    if not version:
        return "unknown", None
    if domain == "unsat" and violation == "skipped" and reason == "infeasible-domain":
        return "infeasible-domain", None
    if domain != "sat":
        return "unknown", None
    if violation == "unsat" and reason in {"enumeration-exhausted", "negated-property-unsatisfiable"}:
        return ("bounded-only" if model.bounds else "proven-under-assumptions"), None
    if violation == "sat" and reason == "violation-found":
        assignment = result["assignment"]
        if model.validates_counterexample(prop, assignment):
            return "counterexample", assignment
    return "unknown", None
