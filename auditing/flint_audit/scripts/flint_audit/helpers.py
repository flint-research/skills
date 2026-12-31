"""Run the bundled specialist CLIs on in-scope inputs, in parallel or one at a time."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .plan import check, hits, load_checks
from .records import AuditError, digest, read_bytes, read_json, redact, relative, write_text
from .registry import Registry

TIMEOUT = 300
# What a specialist reads, and what to supply when the project only has another form of it.
MISSING = {
    "api": "OpenAPI 3.x or GraphQL introspection JSON. Convert YAML or export the schema in a trusted environment.",
    "cloud": "Terraform plan or state JSON, CloudFormation JSON, Kubernetes JSON, or AWS policy JSON.",
    "privacy": "A v1 privacy inventory. Write one from reviewed declarations with the data-inventory skill.",
    "cryptography": "A v1 cryptography inventory. Write one from reviewed usage with the crypto-inventory skill.",
    "formal": "A v1 mathematical model. Write one with the property-formalization skill.",
    "architecture": "A v1 design model. Write one with the system-model skill.",
}
CLOUD_FORMATS = {"terraform-json": "terraform", "cloudformation": "cloudformation", "kubernetes": "kubernetes",
                 "aws-policy": "aws-policy"}


@dataclass
class Job:
    args: list[str]
    # Relative path to source file. A nonempty mapping makes the job run on a private copy of those files.
    stage: dict[str, Path] = field(default_factory=dict)


class Inputs:
    def __init__(self, plan, recon):
        self.root = Path(plan["scope"]["project"])
        self.plan, self.recon = plan, recon
        self.found = hits(recon)
        self.external = {row["path"] for row in recon["supplied"]}
        self.gaps: list[str] = []

    def paths(self, domain, *signals):
        return sorted({p for s in signals for p in self.found.get(domain, {}).get(s, ())})

    def path(self, value) -> Path:
        return Path(value) if value in self.external else self.root / value

    def suffix(self, *extensions):
        return [row["path"] for row in self.recon["files"] if row["path"].endswith(extensions)]


def _project_job(inputs: Inputs, head: list[str], options: list[tuple[str, str]], tail=(), extra=()) -> Job:
    """Build a job whose CLI needs project-relative inputs, staging a copy when an input lives elsewhere."""
    if not any(value in inputs.external for _, value in options):
        return Job([*head, str(inputs.root), *(f"{flag}={value}" for flag, value in options), *tail])
    stage, args = {}, []
    for index, (flag, value) in enumerate(options):
        name = f"flint-supplied-{index}.json" if value in inputs.external else value
        stage[name] = inputs.path(value)
        args.append(f"{flag}={name}")
    stage.update({name: inputs.root / name for name in extra})
    return Job([*head, "{stage}", *args, *tail], stage)


def _single(inputs: Inputs, domain: str, signal: str, flag: str) -> list[tuple[str, str]]:
    paths = inputs.paths(domain, signal)
    if len(paths) > 1:
        # A supplied artifact is a deliberate choice, so it wins over discovered ones.
        chosen = [p for p in paths if p in inputs.external]
        if len(chosen) != 1:
            inputs.gaps.append(f"{len(paths)} {domain} {signal} artifacts matched and none was used. Review each with its specialist CLI.")
            return []
        paths = chosen
    return [(flag, paths[0])] if paths else []


def evm(inputs):
    if not inputs.paths("evm", "solidity"):
        return []
    targets = [t for t in inputs.plan["scope"]["targets"]
               if any(t == "." or p == t or p.startswith(t + "/") for p in inputs.paths("evm", "solidity"))]
    if inputs.plan["scope"]["excluded"]:
        # The specialist walks its whole target, so excluded files must not be there to read.
        files = {p: inputs.root / p for p in inputs.paths("evm", "solidity", "build-config")}
        return [Job(["init", "{stage}", "--target", t, "--output-dir", "{out}"], files) for t in targets]
    return [Job(["init", str(inputs.root), "--target", t, "--output-dir", "{out}"]) for t in targets]


def solana(inputs):
    sources = inputs.paths("solana", "program")
    crates = {p.rpartition("/")[0] for p in inputs.paths("solana", "manifest")}
    sources = sorted({*sources, *(p for p in inputs.suffix(".rs") if any(c == "" or p.startswith(c + "/") for c in crates))})
    if not sources and not inputs.paths("solana", "idl"):
        return []
    options = [("--source", p) for p in sources] + _single(inputs, "solana", "idl", "--idl")
    if "Cargo.lock" in inputs.suffix("Cargo.lock"):
        options.append(("--cargo-lock", "Cargo.lock"))
    options += _single(inputs, "solana", "findings", "--findings")
    return [_project_job(inputs, ["review"], options, ["--output-dir", "{out}"])]


def ton(inputs):
    options = [("--source", p) for p in inputs.paths("ton", "source")] + _single(inputs, "ton", "abi", "--abi")
    if not options:
        return []
    return [_project_job(inputs, ["review"], options + _single(inputs, "ton", "findings", "--findings"), ["--output-dir", "{out}"])]


def move(inputs):
    manifests = {p.rpartition("/")[0]: p for p in inputs.paths("move", "manifest")}
    groups = {}
    for path in inputs.paths("move", "source"):
        owner = max((d for d in manifests if d == "" or path.startswith(d + "/")), key=len, default=None)
        groups.setdefault(owner, []).append(path)
    findings = _single(inputs, "move", "findings", "--findings")
    if findings and len(groups) > 1:
        inputs.gaps.append("Reviewed Move findings were not rendered because the scope has several packages.")
        findings = []
    abis = inputs.paths("move", "abi")
    if abis and len(groups) > 1:
        inputs.gaps.append(f"{len(abis)} Move ABI artifacts were not assigned to one of {len(groups)} packages.")
        abis = []
    jobs = []
    for owner, sources in sorted(groups.items(), key=lambda row: row[0] or ""):
        related = {*sources, manifests.get(owner)}
        dialects = [d for d in ("sui", "aptos") if related & set(inputs.paths("move", d))]
        if len(dialects) != 1:
            inputs.gaps.append(f"The Move dialect of package {owner or '.'} is ambiguous. Run move_audit.py with --dialect.")
            continue
        options = [("--source", p) for p in sources] + ([("--manifest", manifests[owner])] if owner is not None else [])
        options += [("--abi", p) for p in abis] + findings
        jobs.append(_project_job(inputs, ["review"], options, ["--dialect", dialects[0], "--output-dir", "{out}"]))
    return jobs


def api(inputs):
    contracts = [(p, "openapi") for p in inputs.paths("api", "openapi")]
    contracts += [(p, "graphql") for p in inputs.paths("api", "graphql-introspection")]
    policy = _single(inputs, "api", "policy", "--policy")
    if policy and len(contracts) > 1:
        inputs.gaps.append("The API policy was not applied because several contracts matched.")
        policy = []
    cited = []
    if policy:
        operations = read_json(inputs.path(policy[0][1])).get("operations")
        scoped = {row["path"] for row in inputs.recon["files"]}
        cited = sorted({row["source"]["path"] for row in operations if isinstance(row, dict)
                        and isinstance(row.get("source"), dict) and row["source"].get("path") in scoped}
                       if isinstance(operations, list) else ())
    sources = [("--source", p) for p in inputs.paths("api", "fastapi")]
    return [_project_job(inputs, [], [("--contract", p), *policy, *(sources if kind == "openapi" else [])],
                         ["--format", kind, "--output-dir", "{out}"], cited) for p, kind in contracts]


def cloud(inputs):
    return [Job(["review", "--format", kind, "--input", str(inputs.path(p)), "--out", "{out}"])
            for signal, kind in CLOUD_FORMATS.items() for p in inputs.paths("cloud", signal)]


def _inventory(domain):
    def build(inputs):
        jobs = []
        for value in inputs.paths(domain, "inventory"):
            path = inputs.path(value)
            jobs.append(Job([str(path.parent), "--inventory", path.name, "--output-dir", "{out}"]))
        return jobs
    return build


def formal(inputs):
    return [Job(["prove", "--model", str(inputs.path(p)), "--out", "{out}",
                 "--source-root", str(inputs.root if p in inputs.external else inputs.path(p).parent)])
            for p in inputs.paths("formal", "model")]


def architecture(inputs):
    return [Job(["review", "--design", str(inputs.path(p)), "--out", "{out}",
                 "--source-root", str(inputs.root if p in inputs.external else inputs.path(p).parent)])
            for p in inputs.paths("architecture", "design-model")]


BUILDERS = {"evm": evm, "solana": solana, "ton": ton, "move": move, "api": api, "cloud": cloud,
            "privacy": _inventory("privacy"), "cryptography": _inventory("cryptography"),
            "formal": formal, "architecture": architecture}


def _execute(run: Path, script: Path, domain: str, index: int, job: Job) -> dict:
    name = f"{domain}-{index}"
    out = run / "specialists" / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    stage = run / "staged" / name
    shutil.rmtree(stage, ignore_errors=True)
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "SOURCE_DATE_EPOCH") if k in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8", LANG="C.UTF-8")
    try:
        for rel, source in job.stage.items():
            (stage / relative(rel)).parent.mkdir(parents=True, exist_ok=True)
            (stage / relative(rel)).write_bytes(read_bytes(source))
        args = [a.replace("{out}", str(out)).replace("{stage}", str(stage)) if a in ("{out}", "{stage}") else a for a in job.args]
        done = subprocess.run([sys.executable, "-B", "-s", str(script), *args], cwd=run, env=env, timeout=TIMEOUT,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace")
        code, output = done.returncode, done.stdout + done.stderr
    except subprocess.TimeoutExpired:
        code, output = None, f"stopped after {TIMEOUT} seconds"
    except (OSError, ValueError) as error:
        code, output = None, str(error)
    write_text(run / "logs" / f"{name}.txt", redact(output))
    written = sorted(p.parent for p in out.glob("*/run.json"))
    last = redact(" ".join(output.split())[-400:])
    return {"name": name, "ok": code == 0 and len(written) == 1, "note": None if code == 0 else f"{name} exited {code}: {last}",
            "outputs": [p.relative_to(run).as_posix() for p in written]}


def run_helpers(run: Path, plan: dict, recon: dict, domains=(), jobs: int = 4) -> list[dict]:
    registry = Registry()
    planned = [task["domain"] for task in plan["tasks"]]
    if not planned:
        raise AuditError(f"the plan is {plan['status']} and selected no domain, so there is nothing to run")
    if set(domains) - set(planned):
        raise AuditError(f"not in the plan: {', '.join(sorted(set(domains) - set(planned)))}")
    inputs = Inputs(plan, recon)
    changed = [row["path"] for row in (*recon["files"], *recon["supplied"]) if not _current(inputs, row)]
    if changed:
        raise AuditError(f"{len(changed)} scoped file(s) changed since planning, starting with {changed[0]}. Create a new plan")
    work, results = [], {}
    for domain in domains or planned:
        previous = load_checks(run).get(f"helper.{domain}")
        if any(any((run / o / "findings").glob("*.json")) for o in previous["outputs"]):
            # Reviewers write EVM findings into the helper's run, so a second pass must not replace it.
            results[domain] = previous
            continue
        script = registry.package(domain) / registry.specialists[domain]["routing"]["helper"]
        inputs.gaps = []
        if not script.is_file():
            results[domain] = check(run, f"helper.{domain}", status="unavailable", outputs=[], missing_inputs=[],
                                    note="The bundled specialist CLI is missing. Reinstall flint-audit.")
            continue
        built = BUILDERS[domain](inputs)
        if not built and domain in MISSING:
            inputs.gaps.append(MISSING[domain])
        elif not built and not inputs.gaps:
            inputs.gaps.append(f"No {domain} source or artifact that the specialist CLI reads.")
        results[domain] = {"gaps": inputs.gaps, "runs": []}
        work += [(domain, script, index, job) for index, job in enumerate(built, 1)]
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        futures = [(domain, pool.submit(_execute, run, script, domain, index, job)) for domain, script, index, job in work]
        for domain, future in futures:
            results[domain]["runs"].append(future.result())
    rows = []
    for domain, result in results.items():
        if "runs" in result:
            good = [r for r in result["runs"] if r["ok"]]
            notes = [r["note"] or f"{r['name']} wrote no complete run" for r in result["runs"] if not r["ok"]]
            status = ("completed" if good and not notes and not result["gaps"]
                      else "failed" if notes and not good else "incomplete")
            result = check(run, f"helper.{domain}", status=status, missing_inputs=result["gaps"], reviewer=None,
                           outputs=[o for r in result["runs"] for o in r["outputs"]], note=" ".join(notes) or None)
        rows.append(result)
    return rows


def _current(inputs: Inputs, row) -> bool:
    try:
        return digest(read_bytes(inputs.path(row["path"]))) == row["sha256"]
    except (OSError, AuditError):
        return False
