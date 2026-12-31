"""Collect specialist records, apply independent decisions and merge duplicates without losing provenance."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from .plan import load_checks
from .records import AuditError, digest, parse_json, read_bytes, read_json, redact, relative, validate
from .registry import Registry

PREPARED = "declared in an inventory prepared during this audit, so the source needs its own citation"
SEVERITIES = ("critical", "high", "medium", "low", "informational")
CONFIDENCE = ("high", "medium", "low", "unrated")
# Broad weakness classes. They only merge claims that also cite the same lines.
CLASSES = {
    "authorization": ("access", "auth", "permission", "privilege", "role", "signer", "owner", "capability", "iam", "admin"),
    "signature": ("signature", "replay", "nonce", "permit"),
    "reentrancy": ("reentrancy", "external-call", "cpi"),
    "arithmetic": ("arithmetic", "overflow", "rounding", "accounting", "precision"),
    "input-validation": ("input", "validation", "schema"),
    "cryptography": ("crypto", "aead", "tls", "cipher", "hash", "key-", "kdf"),
    "exposure": ("exposure", "public", "disclosure", "personal", "privacy", "transport"),
    "availability": ("denial", "resource", "limit", "availability", "dos"),
    "upgrade": ("upgrade", "initial", "storage-layout"),
}


def weakness(category: str) -> str:
    words = category.lower().replace("_", "-").replace(" ", "-")
    return next((name for name, terms in CLASSES.items() if any(term in words for term in terms)), words)


class Scope:
    """Checks citations against the bytes that are in the project when the report is written."""

    def __init__(self, plan, recon):
        self.root = Path(plan["scope"]["project"])
        self.planned = {row["path"]: row["sha256"] for row in recon["files"]}
        self.lines, self.by_digest = {}, {}
        self.changed = []
        self.supplied, self.prepared = set(), {row["sha256"] for row in recon["supplied"] if row["origin"] == "prepared"}
        for row in recon["supplied"]:
            path = Path(row["path"])
            if path.is_file() and digest(read_bytes(path)) == row["sha256"]:
                self.supplied.add(row["sha256"])
            else:
                self.changed.append(path.name)
        self.supplied -= self.prepared
        for row in recon["files"]:
            try:
                data = read_bytes(self.root / row["path"])
            except (OSError, AuditError):
                data = None
            if data is None or digest(data) != row["sha256"]:
                self.changed.append(row["path"])
            else:
                self.lines[row["path"]] = data.decode("utf-8", "replace").splitlines()
                self.by_digest.setdefault(row["sha256"], row["path"])

    def verify(self, path, sha, start=None, end=None, quote=None) -> str | None:
        """Return why a citation fails, or None when it matches."""
        if path not in self.planned:
            return f"{path} is outside the reviewed scope"
        if path not in self.lines:
            return f"{path} changed after planning"
        if sha != self.planned[path]:
            return f"{path} has a different SHA-256 than the citation"
        lines = self.lines[path]
        if start is not None and not 1 <= start <= end <= len(lines):
            return f"{path}:{start}-{end} is outside the file"
        if quote is not None and " ".join(quote.split()) not in " ".join(" ".join(lines[start - 1:end]).split()):
            return f"the quote does not match {path}:{start}-{end}"
        return None


def _records(run_dir: Path, name: str, key: str | None = None):
    path = run_dir / name
    if not path.is_file():
        return []
    document = read_json(path)
    rows = document.get(key or "records", [])
    return [(row, f"{name}#/{key or 'records'}/{index}") for index, row in enumerate(rows)]


def _evidence(run_dir: Path) -> dict[str, dict]:
    path = run_dir / "evidence.jsonl"
    if not path.is_file():
        return {}
    rows = (parse_json(line, "evidence.jsonl") for line in read_bytes(path).decode("utf-8").splitlines() if line)
    return {row["evidence_id"]: row for row in rows}


def _claim(domain, native_id, title, category, pointer, **fields):
    row = {"domain": domain, "native_id": native_id, "title": title, "category": category, "record": pointer,
           "summary": title, "verdict": "unverified", "native_verdict": None, "severity": None, "triage_priority": None,
           "confidence": "unrated", "confidence_rationale": None, "remediation": None, "regression_test": None,
           "discovered_by": None, "reviewer": None, "review_rationale": None, "evidence_ids": [], "limitations": []}
    return row | fields


VERDICTS = {"supported": "supported", "reproduced": "supported", "rejected": "rejected"}


def _evm(run_dir, root):
    claims = []
    files = sorted((run_dir / "findings").glob("*.json"))
    if not files:
        return claims
    script = Registry().package("evm") / "scripts" / "swarmsec.py"
    done = subprocess.run([sys.executable, "-B", "-s", str(script), "validate", str(run_dir), "--root", str(root)],
                          cwd=run_dir, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    for path in files:
        row = read_json(path)
        review = row.get("verification") or {}
        invalid = [] if done.returncode == 0 else ["The EVM Audit validator rejected this run's findings: "
                                                  + redact(" ".join(done.stdout.split())[:400])]
        claims.append(_claim(
            "evm", row["id"], row["title"], row["category"], f"findings/{path.name}", summary=row["summary"],
            native_verdict=row["status"], verdict="unverified" if invalid else VERDICTS.get(row["status"], "unverified"),
            severity=row["severity"], confidence=row["confidence"], confidence_rationale=review.get("reason"),
            remediation=row["remediation"] or None, regression_test=row["regression_test"] or None,
            discovered_by=row["discovered_by"], reviewer=review.get("verifier"), review_rationale=review.get("reason"),
            evidence_ids=[f"{row['id']}-E{i:03}" for i in range(1, len(row["evidence"]) + 1)],
            limitations=[*row["limitations"], *invalid]))
    return claims


def _chain(domain):
    def read(run_dir, _root):
        return [_claim(domain, row["claim_id"], row["title"], row["claim_type"], pointer, summary=row["summary"],
                       native_verdict=row["verdict"], verdict=VERDICTS.get(row["verdict"], "unverified"),
                       severity=row["severity"], confidence_rationale=row["confidence_rationale"],
                       remediation=row["remediation"], discovered_by=row["discovered_by"],
                       reviewer=(row["reviewer_record"] or {}).get("reviewer"),
                       review_rationale=(row["reviewer_record"] or {}).get("rationale"), evidence_ids=row["evidence_ids"])
                for row, pointer in _records(run_dir, "findings.json", "findings")]
    return read


def _observed(domain, plugin, row, pointer, title, category, priority, **fields):
    return _claim(domain, fields.pop("native_id"), title, category, pointer, triage_priority=priority,
                  discovered_by=plugin, evidence_ids=row["evidence_ids"], **fields)


def _api(run_dir, _root):
    routes = {row["endpoint_id"]: f"{row['method']} {row['route']}" for row, _ in _records(run_dir, "endpoints.json", "endpoints")}
    return [_observed("api", "flint-api-security", row, pointer,
                      f"{row['claim_type'].replace('_', ' ').replace('-', ' ')} on {routes.get(row['endpoint_id'], row['endpoint_id'])}",
                      row["claim_type"], row["priority"], native_id=row["claim_id"], native_verdict=row["verdict"],
                      confidence_rationale=row["confidence_rationale"], remediation=row["remediation"],
                      regression_test=row["regression_check"])
            for row, pointer in _records(run_dir, "findings.json", "findings")]


def _cloud(run_dir, _root):
    verdicts = {row["finding_id"]: row for row, _ in _records(run_dir, "claims.json")}
    return [_observed("cloud", "flint-cloud-security", row, pointer, row["summary"], row["rule"], row["severity"],
                      native_id=row["finding_id"], native_verdict=verdicts[row["finding_id"]]["verdict"],
                      confidence_rationale=verdicts[row["finding_id"]]["confidence_rationale"], remediation=row["follow_up"])
            for row, pointer in _records(run_dir, "posture-findings.json")]


def _privacy(run_dir, _root):
    return [_observed("privacy", "flint-privacy-review", row, pointer,
                      f"{row['claim_type'].replace('-', ' ')} for dataset {row['dataset_id']}", row["claim_type"], row["priority"],
                      native_id=row["claim_id"], native_verdict=row["verdict"], remediation=row["control"],
                      confidence_rationale=row["confidence_rationale"], regression_test=row["synthetic_check"])
            for row, pointer in _records(run_dir, "controls-checklist.json", "controls")]


def _crypto(run_dir, _root):
    return [_observed("cryptography", "flint-cryptography-review", row, pointer,
                      f"{row['rule'].replace('-', ' ')} for {', '.join(row['subjects'])}", row["rule"], row["priority"],
                      native_id=row["id"], native_verdict=row["result"], summary=row["description"], remediation=row["remediation"])
            for row, pointer in _records(run_dir, "spec-mapping.json", "checks") if row["result"] != "consistent"]


def _formal(run_dir, _root):
    """A counterexample is recorded as a rejected property, so it becomes a hypothesis about the source."""
    described = {row["id"]: row for row, _ in _records(run_dir, "properties.json")}
    claims = {row["property_id"]: row for row, _ in _records(run_dir, "claims.json")}
    return [_observed("formal", "flint-formal-verification", claims[row["property_id"]], pointer,
                      f"Property {row['property_id']}: {row['status']}", "mathematical-property", None,
                      native_id=claims[row["property_id"]]["claim_id"], native_verdict=row["status"],
                      summary=described[row["property_id"]]["description"],
                      confidence_rationale=claims[row["property_id"]]["confidence_rationale"],
                      limitations=["The result describes the supplied model. Its match to the source needs review."])
            for row, pointer in _records(run_dir, "proof-runs.json") if row["status"] not in PROVEN]


PROVEN = ("proven-under-assumptions", "bounded-only")


def _architecture(run_dir, _root):
    return [_observed("architecture", "flint-secure-architecture", row, pointer, f"{row['scenario']} ({row['entity_id']})",
                      row["rule"], row["priority"], native_id=row["id"], native_verdict=row["status"],
                      remediation=f"Decide on a control: {', '.join(row['control_options'])}." if row["control_options"] else None)
            for row, pointer in _records(run_dir, "threat-register.json") if row["status"] != "addressed-in-design"]


READERS = {"evm": _evm, "solana": _chain("solana"), "ton": _chain("ton"), "move": _chain("move"), "api": _api,
           "cloud": _cloud, "privacy": _privacy, "cryptography": _crypto, "formal": _formal, "architecture": _architecture}


def collect(run: Path, plan: dict, recon: dict, scope: Scope) -> dict:
    registry = Registry()
    owners = {row["id"]: domain for domain, row in registry.specialists.items()}
    owners["swarmsec-audit"] = "evm"
    claims, proofs, evidence, runs, gaps, attached = [], [], {}, [], [], []
    for row in load_checks(run).values():
        attached += [output for output in row["outputs"] if output not in attached]
    counts = {}
    for output in sorted(attached, key=lambda o: (not o.startswith("specialists/"), o)):
        run_dir = run / relative(output)
        if not (run_dir / "run.json").is_file():
            gaps.append(f"{output} is recorded as an output and has no run.json.")
            continue
        try:
            meta = read_json(run_dir / "run.json")
            domain = owners.get(meta.get("plugin_id"), "evm" if (run_dir / "findings").is_dir() else None)
            if domain is None:
                raise AuditError("the producing specialist is not recognized")
            found = READERS[domain](run_dir, scope.root)
            records = _evidence(run_dir)
        except (AuditError, OSError, KeyError, TypeError, AttributeError, UnicodeDecodeError, subprocess.TimeoutExpired) as error:
            gaps.append(f"{output} could not be read: {type(error).__name__}: {redact(str(error))[:300]}")
            continue
        counts[domain] = counts.get(domain, 0) + 1
        label = f"{domain}-{counts[domain]}"
        runs.append({"label": label, "domain": domain, "path": output, "native_run_id": meta.get("run_id"),
                     "coverage_gaps": redact(meta.get("coverage_gaps", []))})
        if domain == "formal":
            proofs += [{"run": label, "property_id": row["property_id"], "status": row["status"], "engine": row["engine"],
                        "record": f"{output}/{pointer}"}
                       for row, pointer in _records(run_dir, "proof-runs.json") if row["status"] in PROVEN]
        for claim in found:
            claim["ref"] = f"{label}:{claim['native_id']}"
            claim["record"] = f"{output}/{claim['record']}"
            claim["citations"] = [_locate(records.get(ref), ref, scope) for ref in claim.pop("evidence_ids")]
            for citation in claim["citations"]:
                if citation["evidence_id"] in records:
                    evidence.setdefault((output, citation["evidence_id"]), records[citation["evidence_id"]])
            if domain == "evm" and not records:
                claim["limitations"].append("The EVM run has no evidence export. Render it with swarmsec.py render.")
            claims.append(claim)
    claims += _own(run, scope)
    return {"claims": redact(claims), "proofs": proofs, "evidence": evidence, "runs": runs, "gaps": gaps}


def _locate(record, ref, scope: Scope) -> dict:
    """Map a specialist evidence record to a project file and check that it still matches."""
    row = {"evidence_id": ref, "path": None, "start_line": None, "end_line": None, "pointer": None, "sha256": None, "problem": None}
    if record is None:
        return row | {"problem": "evidence record not found"}
    sha, location, locator = record.get("sha256"), record.get("location"), record.get("source_locator")
    path = locator if locator in scope.planned else scope.by_digest.get(sha)
    if isinstance(location, dict):
        row.update(start_line=location.get("start_line"), end_line=location.get("end_line"), pointer=location.get("json_pointer"))
    elif isinstance(location, str):
        lines = re.fullmatch(r"lines (\d+)-(\d+)", location)
        row.update(start_line=int(lines[1]), end_line=int(lines[2])) if lines else row.update(pointer=location)
    row.update(path=path, sha256=sha)
    if path is None:
        if sha in scope.supplied:
            return row | {"supplied": True}
        return row | {"problem": PREPARED
                      if sha in scope.prepared else "evidence does not map to a reviewed file"}
    return row | {"problem": scope.verify(path, sha, row["start_line"], row["end_line"])}


def _cite(items, scope):
    return [{"evidence_id": None, "path": c["path"], "start_line": c["start_line"], "end_line": c["end_line"], "pointer": None,
             "sha256": c["sha256"], "problem": scope.verify(c["path"], c["sha256"], c["start_line"], c["end_line"], c["quote"])}
            for c in items]


def _load(run: Path, folder: str, definition: str):
    for path in sorted((run / folder).glob("*.json")):
        row = read_json(path)
        errors = validate(row, definition)
        if errors:
            raise AuditError(f"{folder}/{path.name}: {'; '.join(errors[:5])}")
        yield path, row


def _own(run: Path, scope: Scope) -> list[dict]:
    claims, seen = [], set()
    for path, row in _load(run, "findings", "finding"):
        if row["id"] in seen:
            raise AuditError(f"duplicate finding ID {row['id']}")
        seen.add(row["id"])
        review = row["reviewer_record"] or {}
        claims.append(_claim(
            row["domain"], row["id"], row["title"], row["category"], f"findings/{path.name}", ref=f"flint:{row['id']}",
            summary=row["summary"], native_verdict=row["verdict"], verdict=VERDICTS.get(row["verdict"], "unverified"),
            severity=row["severity"], confidence=row["confidence"], confidence_rationale=row["confidence_rationale"],
            severity_rationale=row["severity_rationale"], remediation=row["remediation"], regression_test=row["regression_test"],
            discovered_by=row["discovered_by"], reviewer=review.get("reviewer"), review_rationale=review.get("rationale"),
            limitations=row["limitations"], citations=_cite(row["citations"], scope)))
        del claims[-1]["evidence_ids"]
    return claims


def _overlap(left, right) -> bool:
    """True when both claims cite mostly the same lines of one file."""
    for a in left["citations"]:
        for b in right["citations"]:
            if a["problem"] or b["problem"] or a["path"] != b["path"] or a["start_line"] is None or b["start_line"] is None:
                continue
            shared = min(a["end_line"], b["end_line"]) - max(a["start_line"], b["start_line"]) + 1
            union = max(a["end_line"], b["end_line"]) - min(a["start_line"], b["start_line"]) + 1
            if shared * 2 >= union:
                return True
    return False


def _touches(left, right) -> bool:
    return any(a["path"] is not None and a["path"] == b["path"] and a["start_line"] is not None and b["start_line"] is not None
               and a["start_line"] <= b["end_line"] and b["start_line"] <= a["end_line"]
               for a in left["citations"] for b in right["citations"])


def _origin(claim) -> str:
    label = claim["ref"].split(":", 1)[0]
    return f"{label}-{claim['domain']}" if label == "flint" else label


def same(left, right) -> str | None:
    if _origin(left) != _origin(right) and left["domain"] == right["domain"] and left["native_id"] == right["native_id"]:
        shas = [{c["sha256"] for c in row["citations"]} for row in (left, right)]
        if shas[0] and shas[0] == shas[1]:
            return "same specialist record in two runs"
    # Claims from one specialist run were already distinguished by that specialist.
    if (_origin(left) != _origin(right) and weakness(left["category"]) == weakness(right["category"]) and _overlap(left, right)):
        return f"same {weakness(left['category'])} weakness at the same lines"
    return None


def consolidate(collected: dict, run: Path, scope: Scope, tools: set[str]) -> list[dict]:
    claims = {row["ref"]: row for row in collected["claims"]}
    parent = {ref: ref for ref in claims}
    reasons = {}

    def root(ref):
        while parent[ref] != ref:
            ref = parent[ref]
        return ref

    def join(a, b, reason):
        a, b = sorted((root(a), root(b)))
        if a != b:
            parent[b] = a
        reasons.setdefault(a, set()).update({reason} | reasons.pop(b, set()))

    decisions = []
    for path, document in _load(run, "decisions", "decisions"):
        for row in document["decisions"]:
            missing = [ref for ref in row["claims"] if ref not in claims]
            if missing:
                raise AuditError(f"decisions/{path.name} refers to unknown claims: {', '.join(missing)}")
            decisions.append(row | {"reviewer": document["reviewer"], "record": f"decisions/{path.name}",
                                    "citations": _cite(row["citations"], scope)})
            for ref in row["claims"][1:]:
                join(row["claims"][0], ref, f"merged by {document['reviewer']}")
    refs = sorted(claims)
    for index, a in enumerate(refs):
        for b in refs[index + 1:]:
            reason = same(claims[a], claims[b])
            if reason:
                join(a, b, reason)
    groups = {}
    for ref in refs:
        groups.setdefault(root(ref), []).append(claims[ref])
    results = [_resolve(members, [d for d in decisions if set(d["claims"]) & {m["ref"] for m in members}],
                        sorted(reasons.get(key, ())), tools) for key, members in groups.items()]
    for row in results:
        row["related"] = sorted(other["id"] for other in results if other is not row and any(
            _touches(claims[a["ref"]], claims[b["ref"]]) for a in row["sources"] for b in other["sources"]))
    return sorted(results, key=lambda r: (SEVERITIES.index(r["severity"]) if r["severity"] in SEVERITIES else 9, r["id"]))


def _resolve(members, decisions, reasons, tools) -> dict:
    refs = {m["ref"] for m in members}
    settled = [d for d in decisions if set(d["claims"]) == refs]
    verdicts, notes = set(), []
    for member in members:
        ruling = {d["verdict"] for d in decisions if member["ref"] in d["claims"]}
        verdicts |= ruling or {member["verdict"]}
    final = settled[-1] if len({d["verdict"] for d in settled}) == 1 else None
    if final:
        verdict = VERDICTS.get(final["verdict"], "unverified")
        verdicts = {verdict}
    elif {"supported", "rejected"} <= verdicts:
        verdict = "conflicted"
        notes.append("Reviewers disagree. An independent decision that names every merged claim must settle it.")
    else:
        verdict = "supported" if "supported" in verdicts else "rejected" if verdicts == {"rejected"} else "unverified"

    deciding = final or next((d for d in decisions if VERDICTS.get(d["verdict"]) == verdict), None)
    ranked = sorted(members, key=lambda m: (m["verdict"] != verdict, SEVERITIES.index(m["severity"]) if m["severity"] else 9, m["ref"]))
    lead = ranked[0]
    pick = lambda key: (deciding or {}).get(key) or next((m[key] for m in ranked if m.get(key) not in (None, "", "unrated")), None)  # noqa: E731
    severities = sorted({m["severity"] for m in members if m["severity"]}, key=SEVERITIES.index)
    severity = (deciding or {}).get("severity") or (severities[0] if severities else None)
    if len(severities) > 1:
        notes.append(f"Specialists rated severity differently: {', '.join(severities)}.")
    citations = [c for m in ranked for c in m["citations"]] + [c for d in decisions for c in d["citations"]]
    reviewer = deciding["reviewer"] if deciding else lead["reviewer"]
    authors = {str(m["discovered_by"]).casefold() for m in members}
    if verdict == "supported":
        failures = []
        if not reviewer or reviewer.casefold() in authors | tools:
            failures.append("no independent reviewer")
        if not any(c["problem"] is None for c in citations):
            failures.append("no citation matches the reviewed files")
        if not pick("remediation"):
            failures.append("no remediation")
        if not severity:
            failures.append("no severity rating")
        if failures:
            verdict = "unverified"
            notes.append(f"Submitted as supported and held back: {', '.join(failures)}.")
    problems = sorted({c["problem"] for c in citations if c["problem"]})
    notes += [f"Citation problem: {p}." for p in problems if p != PREPARED]
    key = digest("\n".join(sorted(refs)).encode())[:12]
    return {
        "id": f"FA-{key}", "title": lead["title"], "summary": lead["summary"], "category": lead["category"],
        "weakness": weakness(lead["category"]), "domains": sorted({m["domain"] for m in members}), "verdict": verdict,
        "severity": severity, "severity_rationale": pick("severity_rationale") or (
            f"Rated by the {lead['domain']} specialist. See {lead['record']}." if severity else None),
        "triage_priority": pick("triage_priority"), "confidence": pick("confidence") or "unrated",
        "confidence_rationale": pick("confidence_rationale"), "reviewer": reviewer,
        "review_rationale": deciding["rationale"] if deciding else lead["review_rationale"],
        "remediation": pick("remediation"), "regression_test": pick("regression_test"),
        "limitations": sorted({x for m in members for x in m["limitations"]}), "notes": notes, "merge_reasons": reasons,
        "sources": [{key: m[key] for key in ("ref", "domain", "native_id", "native_verdict", "severity", "triage_priority",
                                            "discovered_by", "reviewer", "record", "citations")} for m in sorted(members, key=lambda m: m["ref"])],
        "decisions": [{"record": d["record"], "reviewer": d["reviewer"], "verdict": d["verdict"], "claims": d["claims"],
                       "rationale": d["rationale"], "citations": d["citations"]} for d in decisions],
    }
