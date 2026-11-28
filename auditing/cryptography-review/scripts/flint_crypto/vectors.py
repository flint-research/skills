"""Run fixed public positive and negative checks in this Python runtime."""

from __future__ import annotations

import hashlib
import hmac

from . import SCHEMA_VERSION

RFC4231 = "https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2"
SHA_REFERENCE = "https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing"


def builtin(evidence):
    cases = [
        ("public-sha256-abc", "sha256", "known-answer", SHA_REFERENCE),
        ("public-hmac-rfc4231-case1", "hmac-sha256", "known-answer", RFC4231),
        ("public-hmac-changed-tag", "hmac-sha256", "tamper-rejection", RFC4231),
    ]
    expected_hash = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    expected_mac = bytes.fromhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    actual_hash = hashlib.sha256(b"abc").digest()
    actual_mac = hmac.digest(b"\x0b" * 20, b"Hi There", "sha256")
    changed_tag = bytes([expected_mac[0] ^ 1]) + expected_mac[1:]
    results = (
        hmac.compare_digest(actual_hash, expected_hash),
        hmac.compare_digest(actual_mac, expected_mac),
        hmac.compare_digest(actual_mac, expected_mac) and not hmac.compare_digest(actual_mac, changed_tag),
    )
    return [
        {"id": name, "execution": "cli-runtime", "algorithm": algorithm, "operation_id": None,
         "case": case, "outcome": "pass" if ok else "fail", "reference": source,
         "evidence_ids": [evidence.add(f"/{name}", "Fixed public vector result", builtin=True)]}
        for (name, algorithm, case, source), ok in zip(cases, results, strict=True)
    ]


def results(review, evidence):
    supplied = [
        {"id": item["id"], "execution": "supplied-attestation",
         "algorithm": review.data["operations"][item["operation_id"]]["algorithm"],
         "operation_id": item["operation_id"], "case": item["case"], "outcome": item["outcome"],
         "reference": None, "evidence_ids": item["evidence_ids"]}
        for item in review.data["test_results"].values()
    ]
    return {"schema_version": SCHEMA_VERSION, "results": builtin(evidence) + supplied}
