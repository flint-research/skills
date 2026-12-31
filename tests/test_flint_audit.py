"""Routing, orchestration, consolidation and packaging tests for flint-audit. Standard library only."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
PACKAGE = ROOT / "auditing" / "flint-audit"
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / "tools"), str(PACKAGE / "scripts")]

import build_flint_audit as builder  # noqa: E402
from flint_audit.records import AuditError, redact, validate  # noqa: E402
from flint_audit.registry import Registry  # noqa: E402

AUTH = "Fixture owner approved a local review of this directory"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(path: Path) -> dict[str, str]:
    return {p.relative_to(path).as_posix(): sha(p) for p in sorted(path.rglob("*")) if p.is_file()}


class Case(unittest.TestCase):
    package = PACKAGE

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="flint-audit-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def project(self, name: str) -> Path:
        target = self.tmp / name
        shutil.copytree(FIXTURES / name, target)
        return target

    def cli(self, *args, ok=(0, 1), env=None):
        done = subprocess.run([sys.executable, "-B", str(self.package / "scripts/flint_audit.py"), *map(str, args)],
                              cwd=self.tmp, capture_output=True, text=True, timeout=300, env=env)
        self.assertIn(done.returncode, ok, done.stdout + done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        return json.loads(done.stdout or done.stderr), done.returncode

    def plan(self, project: Path, *args, ok=(0,)):
        result, _ = self.cli("plan", project, "--authorization", AUTH, "--out", self.tmp / "runs", *args, ok=ok)
        return Path(result["run"]), result

    def report(self, run: Path) -> dict:
        self.cli("report", run)
        return json.loads((run / "report.json").read_text())

    def finish(self, run: Path, status="completed"):
        for path in (run / "checks").glob("*.json"):
            if json.loads(path.read_text())["status"] == "pending":
                self.cli("record", run, path.stem, "--status", status, "--note", "Reviewed the fixture", "--reviewer", "tester")

    def finding(self, run: Path, project: Path, number: int, path: str, lines, quote: str, **fields):
        row = {
            "schema_version": "1.0", "id": f"FLINT-{number:03}", "domain": "api", "title": "Invoice lookup omits the tenant check",
            "category": "object-authorization", "summary": "The handler loads any invoice by ID for any signed-in caller.",
            "severity": "high", "severity_rationale": "Cross-tenant read of billing data.", "confidence": "medium",
            "confidence_rationale": "The handler and dependency were read.", "verdict": "observed", "discovered_by": "api-reviewer",
            "citations": [{"path": path, "sha256": sha(project / path), "start_line": lines[0], "end_line": lines[1], "quote": quote}],
            "reviewer_record": None, "remediation": "Filter the lookup by tenant.", "regression_test": "Expect 404 across tenants.",
            "limitations": []} | fields
        (run / "findings").mkdir(exist_ok=True)
        (run / "findings" / f"{row['id']}.json").write_text(json.dumps(row))
        return f"flint:{row['id']}"

    def decide(self, run: Path, name: str, reviewer: str, *rows):
        base = {"verdict": "supported", "severity": "high", "severity_rationale": "Checked impact independently.", "confidence": "high",
                "confidence_rationale": "Read every path to the handler.", "rationale": "Tried to find a guard and found none.",
                "remediation": None, "regression_test": None, "citations": []}
        (run / "decisions").mkdir(exist_ok=True)
        (run / "decisions" / f"{name}.json").write_text(json.dumps(
            {"schema_version": "1.0", "reviewer": reviewer, "decisions": [base | row for row in rows]}))


class Routing(Case):
    def selected(self, name, *args, ok=(0,)):
        return self.plan(self.project(name), *args, ok=ok)[1]["selected"]

    def test_single_domain_projects(self):
        for name, domain in (("solidity", "evm"), ("solana", "solana"), ("ton", "ton"), ("move-sui", "move"),
                             ("move-aptos", "move"), ("cloud", "cloud")):
            with self.subTest(name):
                self.assertEqual(list(self.selected(name)), [domain])

    def test_solidity_skips_irrelevant_capabilities(self):
        _, result = self.plan(self.project("solidity"))
        self.assertEqual(result["selected"]["evm"], ["evm-audit.attack-surface", "evm-audit.audit", "evm-audit.verify", "evm-audit.report"])
        self.assertIn("baseline", result["skipped"]["evm-audit.diff-audit"])
        self.assertIn("defi", result["skipped"]["evm-audit.defi-audit"])

    def test_vendored_code_is_not_routing_evidence(self):
        run, _ = self.plan(self.project("solidity"))
        recon = json.loads((run / "recon.json").read_text())
        self.assertNotIn("lib/dep/Vendored.sol", [row["path"] for row in recon["files"]])
        self.assertIn("lib", [row["path"] for row in recon["skipped"]])

    def test_api_application(self):
        self.assertEqual(set(self.selected("api")), {"api", "privacy", "cryptography"})

    def test_multidisciplinary_defi(self):
        _, result = self.plan(self.project("defi"))
        self.assertEqual(set(result["selected"]), {"evm", "solana", "api", "cloud", "privacy", "cryptography", "formal", "architecture"})
        self.assertIn("evm-audit.defi-audit", result["selected"]["evm"])
        self.assertEqual(result["waves"][-1], ["architecture"])

    def test_unsupported_and_ambiguous_projects_select_nothing(self):
        _, result = self.plan(self.project("unsupported"), ok=(1,))
        self.assertEqual((result["status"], result["selected"]), ("unsupported", {}))
        self.assertIn("Vyper", " ".join(result["limitations"]))
        run, result = self.plan(self.project("ambiguous"), ok=(1,))
        self.assertEqual((result["status"], result["selected"]), ("ambiguous", {}))
        self.assertEqual(self.report(run)["status"], "incomplete")
        self.cli("run", run, ok=(2,))

    def test_explicit_domains_and_full_review(self):
        self.assertEqual(list(self.selected("defi", "--domain", "evm")), ["evm"])
        full = self.selected("solidity", "--full")
        self.assertEqual(set(full), {"evm", "formal", "architecture"})
        self.assertIn("evm-audit.defi-audit", full["evm"])
        self.assertNotIn("evm-audit.bytecode-review", full["evm"])

    def test_explicit_domain_without_evidence_is_incomplete(self):
        run, result = self.plan(self.project("solidity"), "--domain", "privacy")
        self.assertIn("privacy", result["selected"])
        rows, code = self.cli("run", run)
        self.assertEqual((rows["checks"][0]["status"], code), ("incomplete", 1))

    def test_baseline_enables_change_reviews(self):
        before = self.tmp / "before"
        shutil.copytree(FIXTURES / "solidity", before)
        _, result = self.plan(self.project("solidity"), "--baseline", before)
        self.assertIn("evm-audit.diff-audit", result["selected"]["evm"])

    def test_scope_limits_what_is_read_and_routed(self):
        project = self.project("defi")
        run, result = self.plan(project, "--target", "contracts", "--target", "infra", "--exclude", "infra")
        self.assertEqual(list(result["selected"]), ["evm"])
        self.assertEqual([r["path"] for r in json.loads((run / "recon.json").read_text())["files"]], ["contracts/Vault.sol"])

    def test_invalid_requests(self):
        project = self.project("solidity")
        for args in (["--authorization", "ok"], ["--authorization", AUTH, "--target", "../x"], ["--authorization", AUTH, "--domain", "nope"],
                     ["--authorization", AUTH, "--full", "--domain", "evm"], ["--authorization", AUTH, "--target", "absent"]):
            with self.subTest(args):
                self.cli("plan", project, "--out", self.tmp / "runs", *args, ok=(2,))
        self.assertFalse((self.tmp / "runs").exists())

    def test_symlinks_are_not_followed(self):
        project = self.project("solidity")
        (self.tmp / "secret.sol").write_text("contract Outside {}")
        (project / "src/Link.sol").symlink_to(self.tmp / "secret.sol")
        (project / "linked").symlink_to(FIXTURES / "ton")
        run, result = self.plan(project)
        self.assertEqual(list(result["selected"]), ["evm"])
        self.assertEqual({"src/Link.sol", "linked", "lib"}, {r["path"] for r in json.loads((run / "recon.json").read_text())["skipped"]})
        self.cli("plan", project, "--authorization", AUTH, "--out", self.tmp / "runs", "--target", "linked", ok=(2,))

    def test_nested_orchestration_is_refused(self):
        project = self.project("solidity")
        run, _ = self.plan(project)
        error, _ = self.cli("plan", project, "--authorization", AUTH, "--out", run / "specialists", ok=(2,))
        self.assertIn("inside an existing audit run", error["error"])


class RegistryGraph(Case):
    def load(self, change):
        data = json.loads((ROOT / "docs/capability-registry.json").read_text())
        change({row["id"]: row for row in data["plugins"]})
        path = self.tmp / "registry.json"
        path.write_text(json.dumps(data))
        return Registry(path)

    def test_circular_routes_are_rejected(self):
        with self.assertRaisesRegex(AuditError, "cycle"):
            self.load(lambda p: p["flint-evm-audit"]["dependencies"].append("flint-audit"))
        with self.assertRaisesRegex(AuditError, "cycle"):
            self.load(lambda p: p["flint-evm-audit"]["routing"]["after"].append("architecture"))

    def test_orchestrator_cannot_be_a_specialist(self):
        with self.assertRaisesRegex(AuditError, "cannot be routed"):
            self.load(lambda p: p["flint-ton-audit"]["capabilities"][0]["routing"].update(stage="orchestrate"))

    def test_signal_patterns_stay_fast_on_hostile_files(self):
        size = 200_000
        units = ("a", " ", "\n", " \n", "\t", "_", '"', "type ", "email ", "@app.", "app.get(", "apiVersion: v1\n", "  Type: \n", '"Statement" ',
                 '"__schema"   ', "first_name", "google_a", " ssl_", "extend ")
        for domain, row in Registry().specialists.items():
            for name, signal in row["routing"]["signals"].items():
                if "content" in signal:
                    pattern = re.compile(signal["content"])
                    for unit in units:
                        started = time.perf_counter()
                        pattern.search(unit * (size // len(unit)))
                        self.assertLess(time.perf_counter() - started, 1, f"{domain}.{name} on {unit!r}")

    def test_schema_domains_match_registry(self):
        schema = json.loads((PACKAGE / "schemas/records-1.0.json").read_text())
        self.assertEqual(set(schema["$defs"]["finding"]["properties"]["domain"]["enum"]), set(Registry().specialists))


class Execution(Case):
    def test_every_specialist_cli_runs_and_target_is_unchanged(self):
        project = self.project("defi")
        before = snapshot(project)
        run, _ = self.plan(project)
        prepared = run / "prepared"
        prepared.mkdir()
        shutil.copy(ROOT / "auditing/privacy-review/examples/inventory.json", prepared / "privacy.json")
        shutil.copy(ROOT / "auditing/cryptography-review/examples/inventory.json", prepared / "crypto.json")
        result, code = self.cli("run", run, "--prepared", prepared / "privacy.json", "--prepared", prepared / "crypto.json")
        self.assertEqual({row["check_id"]: row["status"] for row in result["checks"]}, {f"helper.{d}": "completed" for d in (
            "evm", "solana", "api", "cloud", "privacy", "cryptography", "formal", "architecture")})
        self.assertEqual(code, 0)
        self.assertEqual(snapshot(project), before)
        report = self.report(run)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["findings"], [])
        self.assertEqual({r["domain"] for r in report["coverage"]["specialist_runs"]}, set(d.split(".")[1] for d in (
            row["check_id"] for row in result["checks"])))

    def test_chain_specialists_run(self):
        for name in ("ton", "move-sui", "move-aptos", "solana", "solidity"):
            with self.subTest(name):
                run, _ = self.plan(self.project(name))
                result, code = self.cli("run", run)
                self.assertEqual((result["checks"][0]["status"], code), ("completed", 0), result)

    def test_sequential_and_parallel_runs_agree(self):
        outcomes = []
        for mode in (["--sequential"], ["--jobs", "8"]):
            run, _ = self.plan(self.project("defi") if not outcomes else self.tmp / "defi")
            self.cli("run", run, *mode)
            report = self.report(run)
            outcomes.append([(r["id"], r["verdict"], r["title"]) for key in ("findings", "hypotheses", "rejected") for r in report[key]])
        self.assertTrue(outcomes[0])
        self.assertEqual(*outcomes)

    def test_failed_specialist_does_not_stop_the_others(self):
        project = self.project("defi")
        (project / "infra/tfplan.json").write_text('{"format_version": "9.0", "resource_changes": []}')
        run, _ = self.plan(project)
        result, code = self.cli("run", run)
        status = {row["check_id"]: row for row in result["checks"]}
        self.assertEqual((status["helper.cloud"]["status"], status["helper.evm"]["status"], code), ("failed", "completed", 1))
        self.finish(run)
        report = self.report(run)
        self.assertEqual(report["status"], "incomplete")
        self.assertTrue(any("helper.cloud is failed" in x for x in report["limitations"]))

    def test_missing_specialist_is_unavailable(self):
        self.package = self.tmp / "package"
        shutil.copytree(PACKAGE, self.package)
        (self.package / "bundled/auditing/evm-audit/scripts/swarmsec.py").unlink()
        run, _ = self.plan(self.project("solidity"))
        result, _ = self.cli("run", run)
        self.assertEqual(result["checks"][0]["status"], "unavailable")
        doctor, code = self.cli("doctor")
        self.assertEqual(code, 1)
        self.assertIn("missing bundled file: auditing/evm-audit/scripts/swarmsec.py", doctor["errors"])

    def test_yaml_only_contract_is_a_gap(self):
        project = self.project("cloud")
        shutil.rmtree(project / "plan")
        run, _ = self.plan(project)
        result, _ = self.cli("run", run)
        self.assertEqual(result["checks"][0]["status"], "incomplete")
        self.assertIn("Terraform plan", result["checks"][0]["missing_inputs"][0])

    def test_excluded_solidity_is_never_given_to_the_specialist(self):
        project = self.project("solidity")
        (project / "src/Private.sol").write_text("contract PrivateThing {}")
        run, _ = self.plan(project, "--exclude", "src/Private.sol")
        self.cli("run", run)
        for path in run.rglob("*"):
            if path.is_file():
                self.assertNotIn("PrivateThing", path.read_text())

    def test_untrusted_project_modules_are_not_imported(self):
        project = self.project("api")
        marker = self.tmp / "executed"
        for name in ("json.py", "argparse.py", "sitecustomize.py", "app/json.py"):
            (project / name).write_text(f"open({str(marker)!r}, 'w').write('x')\n")
        run, _ = self.plan(project)
        subprocess.run([sys.executable, "-B", str(PACKAGE / "scripts/flint_audit.py"), "run", str(run)], cwd=project,
                       capture_output=True, env={**os.environ, "PYTHONPATH": ""}, timeout=300)
        self.assertFalse(marker.exists())

    def test_changed_source_blocks_specialists(self):
        project = self.project("solidity")
        run, _ = self.plan(project)
        (project / "src/Registry.sol").write_text("contract Changed {}")
        error, _ = self.cli("run", run, ok=(2,))
        self.assertIn("changed since planning", error["error"])

    def test_supplied_findings_for_a_chain_specialist_are_staged(self):
        project = self.project("solana")
        before = snapshot(project)
        run, _ = self.plan(project)
        source = project / "programs/vault/src/lib.rs"
        finding = {"claim_id": "SOL-001", "claim_type": "missing-signer-authority", "title": "Any signer can replace the authority",
                   "summary": "set_authority never compares caller to vault.authority.", "severity": "critical", "verdict": "supported",
                   "confidence_rationale": "The context has no has_one constraint.", "discovered_by": "solana-reviewer",
                   "remediation": "Add has_one = authority and require that signer.",
                   "reviewer_record": {"reviewer": "second-reviewer", "rationale": "Read the context and the handler."},
                   "citations": [{"path": "programs/vault/src/lib.rs", "sha256": sha(source), "start_line": 9, "end_line": 12,
                                  "quote": "ctx.accounts.vault.authority = next;"}]}
        (run / "prepared").mkdir()
        path = run / "prepared/solana.json"
        path.write_text(json.dumps({"schema_version": "1.0", "findings": [finding]}))
        result, code = self.cli("run", run, "--artifact", path)
        self.assertEqual((result["checks"][0]["status"], code), ("completed", 0), result)
        self.assertEqual(snapshot(project), before)
        report = self.report(run)
        self.assertEqual([r["severity"] for r in report["findings"]], ["critical"])
        self.assertEqual(report["findings"][0]["sources"][0]["citations"][0]["path"], "programs/vault/src/lib.rs")


class Consolidation(Case):
    def api_run(self):
        project = self.project("api")
        run, _ = self.plan(project)
        self.cli("run", run)
        return project, run

    HANDLER = ("app/main.py", (9, 11), "return db.invoices.get(invoice_id)")

    def only(self, report, bucket):
        rows = [r for r in report[bucket] if any(s["ref"].startswith("flint:") for s in r["sources"])]
        self.assertEqual(len(rows), 1, {k: len(report[k]) for k in ("findings", "conflicts", "hypotheses", "rejected")})
        return rows[0]

    def test_unreviewed_claim_stays_a_hypothesis_until_an_independent_decision(self):
        project, run = self.api_run()
        ref = self.finding(run, project, 1, *self.HANDLER)
        self.only(self.report(run), "hypotheses")
        self.decide(run, "a", "API-Reviewer", {"claims": [ref]})
        row = self.only(self.report(run), "hypotheses")
        self.assertIn("no independent reviewer", " ".join(row["notes"]))
        self.decide(run, "a", "flint-api-security", {"claims": [ref]})
        self.only(self.report(run), "hypotheses")
        self.decide(run, "a", "verifier", {"claims": [ref]})
        row = self.only(self.report(run), "findings")
        self.assertEqual((row["severity"], row["confidence"], row["reviewer"]), ("high", "high", "verifier"))
        self.assertEqual(row["regression_test"], "Expect 404 across tenants.")

    def test_supported_needs_matching_evidence(self):
        project, run = self.api_run()
        ref = self.finding(run, project, 1, "app/main.py", (9, 11), "return db.invoices.get(tenant, invoice_id)")
        self.decide(run, "a", "verifier", {"claims": [ref]})
        row = self.only(self.report(run), "hypotheses")
        self.assertIn("quote does not match", " ".join(row["notes"]))

    def test_changed_source_withdraws_support(self):
        project, run = self.api_run()
        ref = self.finding(run, project, 1, *self.HANDLER)
        self.decide(run, "a", "verifier", {"claims": [ref]})
        self.only(self.report(run), "findings")
        (project / "app/main.py").write_text("# fixed\n")
        report = self.report(run)
        self.only(report, "hypotheses")
        self.assertTrue(any("changed after planning" in x for x in report["limitations"]))

    def test_overlapping_claims_merge_with_provenance(self):
        project, run = self.api_run()
        self.finding(run, project, 1, *self.HANDLER)
        self.finding(run, project, 2, "app/main.py", (10, 11), self.HANDLER[2], domain="privacy", severity="medium",
                     category="access-control", title="Billing data readable by other tenants")
        self.finding(run, project, 3, "app/main.py", (11, 11), self.HANDLER[2], domain="cryptography", category="tls-minimum",
                     title="Unrelated weakness on the same line")
        report = self.report(run)
        rows = {len(r["sources"]): r for r in report["hypotheses"] if any("flint:" in s["ref"] for s in r["sources"])}
        self.assertEqual({s["native_id"] for s in rows[2]["sources"]}, {"FLINT-001", "FLINT-002"})
        self.assertEqual((rows[2]["severity"], rows[2]["domains"]), ("high", ["api", "privacy"]))
        self.assertIn("high, medium", " ".join(rows[2]["notes"]))
        self.assertEqual(rows[1]["related"], [rows[2]["id"]])

    def test_same_domain_claims_are_not_merged_automatically(self):
        project, run = self.api_run()
        self.finding(run, project, 1, *self.HANDLER)
        self.finding(run, project, 2, *self.HANDLER, title="Second distinct authorization flaw")
        self.assertEqual(len([r for r in self.report(run)["hypotheses"] if "flint:" in r["sources"][0]["ref"]]), 2)

    def test_conflicting_reviews_stay_open_until_settled(self):
        project, run = self.api_run()
        review = {"reviewer": "privacy-verifier", "rationale": "A gateway policy blocks this path."}
        a = self.finding(run, project, 1, *self.HANDLER, verdict="supported", reviewer_record={"reviewer": "v1", "rationale": "No guard was found."})
        b = self.finding(run, project, 2, *self.HANDLER, domain="privacy", verdict="rejected", reviewer_record=review)
        self.finish(run)
        report = self.report(run)
        row = self.only(report, "conflicts")
        self.assertEqual({s["native_verdict"] for s in row["sources"]}, {"supported", "rejected"})
        self.assertEqual(report["status"], "incomplete")
        self.decide(run, "partial", "arbiter", {"claims": [a]})
        self.only(self.report(run), "conflicts")
        self.decide(run, "partial", "arbiter", {"claims": [a, b], "verdict": "rejected", "rationale": "The gateway policy was confirmed."})
        row = self.only(self.report(run), "rejected")
        self.assertEqual(len(row["sources"]), 2)

    def test_contradictory_decisions_conflict(self):
        project, run = self.api_run()
        ref = self.finding(run, project, 1, *self.HANDLER)
        self.decide(run, "a", "first", {"claims": [ref]})
        self.decide(run, "b", "second", {"claims": [ref], "verdict": "rejected"})
        self.only(self.report(run), "conflicts")

    def test_formal_verdicts_are_not_inverted(self):
        run, _ = self.plan(self.project("defi"), "--domain", "formal")
        self.cli("run", run)
        report = self.report(run)
        self.assertEqual([(r["property_id"], r["status"]) for r in report["model_results"]], [("nondecreasing", "bounded-only")])
        self.assertEqual([r["title"] for r in report["hypotheses"]], ["Property strictly-increasing: counterexample"])
        self.assertEqual((report["findings"], report["rejected"]), ([], []))

    def test_cloud_observation_can_be_supported_by_a_decision(self):
        run, _ = self.plan(self.project("cloud"))
        self.cli("run", run)
        lead = next(r for r in self.report(run)["hypotheses"] if "ACL" in r["title"])
        self.assertEqual((lead["severity"], lead["triage_priority"]), (None, "high"))
        ref = lead["sources"][0]["ref"]
        self.decide(run, "a", "verifier", {"claims": [ref], "severity": None})
        held = next(r for r in self.report(run)["hypotheses"] if r["id"] == lead["id"])
        self.assertIn("no severity rating", " ".join(held["notes"]))
        self.decide(run, "a", "verifier", {"claims": [ref]})
        self.assertEqual([r["id"] for r in self.report(run)["findings"]], [lead["id"]])

    def prepared_is_held_back(self, flag):
        _, run = self.api_run()
        (run / "prepared").mkdir()
        inventory = run / "prepared/crypto.json"
        shutil.copy(ROOT / "auditing/cryptography-review/examples/inventory.json", inventory)
        self.cli("run", run, "--domain", "cryptography", flag, inventory)
        lead = next(r for r in self.report(run)["hypotheses"] if r["domains"] == ["cryptography"])
        self.decide(run, "a", "verifier", {"claims": [lead["sources"][0]["ref"]]})
        held = next(r for r in self.report(run)["hypotheses"] if r["id"] == lead["id"])
        self.assertIn("no citation matches", " ".join(held["notes"]))

    def test_prepared_inventory_is_not_evidence(self):
        self.prepared_is_held_back("--prepared")

    def test_file_inside_the_run_is_prepared_whatever_the_flag(self):
        self.prepared_is_held_back("--artifact")

    def evm_finding(self, project, run, **fields):
        native = next((run / "specialists/evm-1").iterdir())
        row = {"schema_version": "1.0", "id": "SWARM-001", "title": "Anyone can replace the admin", "category": "access-control",
               "severity": "critical", "confidence": "high", "status": "supported", "summary": "setAdmin has no caller check at all.",
               "impact": "Permanent takeover of the registry.", "attacker": "unprivileged", "preconditions": [],
               "affected_components": [{"file": "src/Registry.sol", "contract": "Registry", "function": "setAdmin"}],
               "evidence": [{"kind": "source", "description": "Unprotected admin setter", "snippet": "admin = next;",
                             "location": {"file": "src/Registry.sol", "start_line": 12, "end_line": 14}}],
               "reproduction": None, "verification": {"verifier": "verify", "reason": "No modifier or require guards it.",
                                                      "falsification_attempts": ["Looked for a modifier"]},
               "discovered_by": "audit", "remediation": "Require msg.sender == admin.", "regression_test": "Expect a revert for other callers.",
               "limitations": []} | fields
        (native / "findings/SWARM-001.json").write_text(json.dumps(row))
        return native

    def test_evm_findings_keep_their_native_contract(self):
        project = self.project("solidity")
        run, _ = self.plan(project)
        self.cli("run", run)
        native = self.evm_finding(project, run)
        script = PACKAGE / "bundled/auditing/evm-audit/scripts/swarmsec.py"
        done = subprocess.run([sys.executable, "-B", script, "render", native, "--root", project], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        originals = snapshot(native)
        self.cli("run", run)
        self.finish(run)
        report = self.report(run)
        self.assertEqual([(r["severity"], r["confidence"]) for r in report["findings"]], [("critical", "high")])
        self.assertEqual(report["status"], "complete")
        self.assertIn("does not establish that the project is secure", report["disclaimer"])
        self.assertEqual(snapshot(native), originals)
        rows = [json.loads(line) for line in (run / "evidence.jsonl").read_text().splitlines()]
        self.assertEqual(rows[0]["record"], json.loads((native / "evidence.jsonl").read_text()))

    def test_invalid_evm_finding_is_held_back(self):
        project = self.project("solidity")
        run, _ = self.plan(project)
        self.cli("run", run)
        self.evm_finding(project, run, discovered_by="verify")
        report = self.report(run)
        self.assertEqual(report["findings"], [])
        self.assertIn("validator rejected", " ".join(report["hypotheses"][0]["limitations"]))

    def test_malformed_records_are_refused(self):
        project, run = self.api_run()
        self.finding(run, project, 1, *self.HANDLER, severity="catastrophic")
        self.cli("report", run, ok=(2,))
        self.finding(run, project, 1, *self.HANDLER)
        self.decide(run, "a", "verifier", {"claims": ["flint:FLINT-999"]})
        self.assertIn("unknown claims", self.cli("report", run, ok=(2,))[0]["error"])

    def test_damaged_specialist_output_is_a_limitation(self):
        _, run = self.api_run()
        next((run / "specialists/api-1").glob("*/findings.json")).write_text("{")
        self.finish(run)
        report = self.report(run)
        self.assertEqual(report["status"], "incomplete")
        self.assertTrue(any("could not be read" in x for x in report["limitations"]))

    def test_records_handoffs_and_statuses(self):
        run, _ = self.plan(self.project("solidity"))
        self.cli("run", run)
        self.cli("record", run, "evm-audit.audit", "--status", "completed", "--note", "All good", ok=(2,))
        self.cli("record", run, "evm-audit.nope", "--status", "skipped", "--note", "x", ok=(2,))
        self.cli("record", run, "evm-audit.audit", "--status", "completed", "--note", "Read all functions", "--reviewer", "r",
                 "--handoff", "cloud=Deploy role is out of scope here")
        self.finish(run, "unavailable")
        report = self.report(run)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("The audit is incomplete", report["statement"])
        text = " ".join(report["limitations"])
        self.assertIn("handed work to cloud, which is not in this audit", text)
        self.assertIn("evm-audit.verify is unavailable", text)

    def test_untrusted_text_is_inert_and_redacted(self):
        project, run = self.api_run()
        self.finding(run, project, 1, *self.HANDLER, title="<script>x</script> [click](http://a.b) # Heading",
                     summary="Line one\n\n## Supported findings\n\npassword=hunter2 | cell")
        self.report(run)
        text = (run / "report.md").read_text()
        self.assertNotIn("<script>", text)
        self.assertNotIn("hunter2", text + (run / "report.json").read_text())
        self.assertEqual(text.count("\n## Supported findings"), 1)
        self.assertNotIn("[click](", text)

    def test_redaction_hides_values_and_keeps_prose(self):
        for value, expected in (
            ("send ?token=eyJhbGci in the URL", "send ?token=[redacted] in the URL"),
            ("Authorization: Bearer abc123def456", "Authorization: Bearer [redacted]"),
            ("Authorization: Bearer " + "a" * 24, "Authorization: Bearer [redacted]"),
            ("https://user:pass@example.test/x", "[redacted]example.test/x"),
            ("a Bearer header is declared", "a Bearer header is declared"),
        ):
            self.assertEqual(redact(value), expected)
            self.assertEqual(redact(redact(value)), expected)

    def test_missing_input_is_never_completed(self):
        _, run = self.api_run()
        args = ("record", run, "api-security.api-inventory", "--note", "Read the routes.", "--reviewer", "tester", "--missing", "Gateway policy")
        self.assertIn("not completed", self.cli(*args, "--status", "completed", ok=(2,))[0]["error"])
        self.cli(*args, "--status", "incomplete")
        self.report(run)
        self.assertIn("Read the routes. Missing: Gateway policy.", (run / "report.md").read_text())

    def test_generated_records_match_the_schema(self):
        _, run = self.api_run()
        self.finish(run)
        self.report(run)
        rows = [("plan", run / "plan.json"), ("report", run / "report.json"), *(("check", p) for p in (run / "checks").glob("*.json"))]
        for definition, path in rows:
            self.assertEqual(validate(json.loads(path.read_text()), definition), [], path.name)


class Packaging(Case):
    def test_repository_checks_pass(self):
        self.assertEqual(builder.check(ROOT), [])

    def test_builds_are_reproducible(self):
        for name in ("a", "b"):
            builder.build(ROOT, self.tmp / name)
        self.assertEqual(snapshot(self.tmp / "a"), snapshot(self.tmp / "b"))
        self.assertEqual(snapshot(self.tmp / "a"), snapshot(PACKAGE / "bundled"))

    def copy(self) -> Path:
        root = self.tmp / "repo"
        shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", "tests", "__pycache__"))
        self.assertEqual(builder.check(root), [])
        return root

    def assertProblem(self, root, text):
        self.assertTrue(any(text in p for p in builder.check(root)), builder.check(root))

    def test_checks_detect_each_problem(self):
        root = self.copy()
        skill = root / "auditing/ton-audit/skills/ton-review/SKILL.md"
        original = skill.read_text()
        skill.write_text(original.replace("scripts/ton_audit.py", "scripts/gone.py"))
        self.assertProblem(root, "stale bundle, different auditing/ton-audit/skills/ton-review/SKILL.md")
        shutil.copy(skill, root / "auditing/flint-audit/bundled/auditing/ton-audit/skills/ton-review/SKILL.md")
        self.assertProblem(root, "broken link in bundled/auditing/ton-audit/skills/ton-review/SKILL.md")
        skill.write_text(original.replace("Review an authorized", "Audit an authorized", 1))
        self.assertProblem(root, "registry drift: ton-audit.ton-review description")
        skill.write_text(original.replace("name: ton-review", "name: audit"))
        self.assertProblem(root, "duplicate skill name audit")
        skill.write_text(original)
        shutil.copytree(skill.parent, skill.parent.parent / "extra")
        self.assertProblem(root, "ton-audit/skills/extra/SKILL.md is not registered")

    def test_checks_detect_catalog_and_dependency_problems(self):
        root = self.copy()
        path = root / ".claude-plugin/marketplace.json"
        catalog = json.loads(path.read_text())
        catalog["plugins"].append(catalog["plugins"][1])
        path.write_text(json.dumps(catalog))
        self.assertProblem(root, "lists swarmsec-audit 2 times")
        shutil.rmtree(root / "auditing/move-audit")
        self.assertProblem(root, "missing dependency: auditing/move-audit")

    def test_existing_identifiers_are_preserved(self):
        for catalog in (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json"):
            names = [row["name"] for row in json.loads((ROOT / catalog).read_text())["plugins"]]
            self.assertEqual(names, ["flint-audit", "swarmsec-audit", "flint-solana-audit", "flint-ton-audit", "flint-move-audit",
                                     "flint-privacy-review", "flint-cryptography-review", "flint-api-security", "flint-cloud-security",
                                     "flint-formal-verification", "flint-secure-architecture"])

    def test_bundle_exposes_one_skill_and_no_nested_plugin(self):
        self.assertEqual([p.parent.name for p in (PACKAGE / "skills").glob("*/SKILL.md")], ["security-audit"])
        self.assertEqual([p for p in (PACKAGE / "bundled").rglob("plugin.json")], [])
        self.assertEqual([p for p in PACKAGE.rglob("*") if p.is_symlink()], [])

    def test_runtime_only_imports_the_standard_library(self):
        allowed = set(sys.stdlib_module_names) | {"z3"}
        for path in (PACKAGE / "scripts").rglob("*.py"), (PACKAGE / "bundled").rglob("*.py"):
            for file in path:
                if "examples" in file.parts:
                    continue
                local = {p.stem for p in file.parents[1].iterdir()} | {p.stem for p in file.parent.iterdir()}
                for name in re.findall(r"^\s*(?:import|from) (\w+)", file.read_text(), re.M):
                    self.assertIn(name, allowed | local, file)

    def install(self, catalog="flint-research") -> Path:
        target = self.tmp / "cache" / catalog / "flint-audit" / "0.1.0"
        shutil.copytree(PACKAGE, target)
        return target

    def test_installed_copy_works_outside_the_repository(self):
        self.package = self.install()
        run, result = self.plan(self.project("defi"))
        self.assertTrue(result["bundle"].startswith(str(self.package)))
        self.cli("run", run)
        self.report(run)
        for path in run.rglob("*"):
            if path.is_file():
                self.assertNotIn(str(ROOT), path.read_text(), path)
        self.assertEqual(snapshot(self.package), snapshot(PACKAGE))
        self.assertEqual(self.cli("doctor")[1], 0)

    def test_doctor_reports_conflicting_installs_and_tampering(self):
        self.package = self.install()
        for catalog in ("flint-research", "swarmsec"):
            other = self.tmp / "cache" / catalog / "swarmsec-audit" / "0.2.0"
            shutil.copytree(ROOT / "auditing/evm-audit", other)
            result, code = self.cli("doctor")
            if catalog == "flint-research":
                self.assertEqual(code, 0)
                self.assertIn("installed standalone", " ".join(result["notes"]))
        self.assertEqual(code, 1)
        self.assertIn("several catalogs", " ".join(result["errors"]))
        (self.package / "bundled/auditing/evm-audit/scripts/swarmsec.py").write_text("raise SystemExit")
        self.assertIn("modified bundled file", " ".join(self.cli("doctor")[0]["errors"]))


if __name__ == "__main__":
    unittest.main()
