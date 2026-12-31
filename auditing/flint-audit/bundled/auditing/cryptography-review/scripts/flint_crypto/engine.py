"""Context-aware policy checks over declared cryptography metadata."""

from __future__ import annotations

from collections import defaultdict

from . import SCHEMA_VERSION
from .records import canonical, digest, indexed

NIST_TRANSITION = "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"
NIST_KEYS = "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
AEAD_SPEC = "https://www.rfc-editor.org/rfc/rfc5116.html"
CHACHA_SPEC = "https://www.rfc-editor.org/rfc/rfc8439.html"
PASSWORD = "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"
STORAGE = "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html"
TLS_BCP = "https://www.rfc-editor.org/rfc/rfc9325.html"
TLS_VERSIONS = ("ssl3", "tls1.0", "tls1.1", "tls1.2", "tls1.3")

# Each check records its reference and the bounded meaning of a result.
RULES = {
    "primitive-fit": (NIST_TRANSITION, "Check the declared primitive against the operation's purpose.",
                      "Select a maintained library primitive suited to the operation.", "high"),
    "provider-version": (STORAGE, "The provider and version are required for implementation review.",
                         "Record the exact library and version, then consult its API and migration guidance.", "medium"),
    "key-reference": (NIST_KEYS, "A keyed operation needs a declared logical key.",
                      "Record a logical key ID and its lifecycle metadata.", "medium"),
    "key-storage": (STORAGE, "Review inline and environment key storage declarations.",
                    "Use an approved secret store or keystore and restrict access to the operation.", "high"),
    "key-generation": (NIST_KEYS, "Key generation should use a cryptographic source or managed provider.",
                       "Generate keys with the provider's supported cryptographic API.", "high"),
    "key-rotation": (NIST_KEYS, "A key lifecycle should identify its rotation and retirement policy.",
                     "Document rotation, retirement and handling of data protected with retired keys.", "medium"),
    "key-role-separation": (NIST_KEYS, "A logical key used across distinct cryptographic roles requires review.",
                             "Use separate keys or protocol-defined derivation contexts for separate roles.", "high"),
    "aead-key-size": (AEAD_SPEC, "Check AES-GCM and related AEAD key sizes against the review profile.",
                      "Use a key size supported by the algorithm and provider.", "high"),
    "aead-nonce-size": (AEAD_SPEC, "This review profile uses a 96-bit nonce for the supported AEADs.",
                        "Confirm the protocol and provider nonce length. Prefer the standard profile.", "medium"),
    "aead-tag-size": (AEAD_SPEC, "This review profile expects a full 128-bit authentication tag.",
                       "Use a full tag or document the protocol's approved truncation profile and bounds.", "medium"),
    "aead-open-auth": (AEAD_SPEC, "Review whether the declared open path gates plaintext use on authentication.",
                       "Use the provider's authenticated open API and handle verification failure before releasing data.", "high"),
    "nonce-strategy": (AEAD_SPEC, "AEAD nonce allocation is reviewed per logical key.",
                       "Use the provider's supported nonce allocation strategy and account for restart and concurrency.", "high"),
    "nonce-uniqueness": (AEAD_SPEC, "AEAD use needs a documented per-key uniqueness argument.",
                         "Record the allocation, key-usage limits and restart or concurrency assumptions.", "high"),
    "synthetic-nonce-repeat": (AEAD_SPEC, "Repeated labels identify the same synthetic nonce and logical key.",
                               "Review nonce allocation and include an isolated restart and concurrency regression check.", "high"),
    "encryption-authentication": (STORAGE, "CBC and CTR are reviewed for separate encrypt-then-MAC protection.",
                                   "Prefer a supported AEAD. Confirm authentication of metadata and ciphertext.", "high"),
    "rsa-key-size": (NIST_TRANSITION, "This RSA review profile uses a 2048-bit minimum.",
                     "Use the applicable key-size policy and a maintained provider.", "high"),
    "signature-hash": (NIST_TRANSITION, "Review the digest declared for the RSA or ECDSA signature operation.",
                       "Use the digest permitted by the current protocol and transition policy.", "high"),
    "password-salt": (PASSWORD, "Password verifiers need a distinct salt per stored record.",
                      "Use the password hashing library's per-record salt construction.", "high"),
    "password-cost": (PASSWORD, "Compare declared password hashing costs with the documented review floor.",
                      "Benchmark the password hashing parameters and document the resulting security budget.", "high"),
    "kdf-context": ("https://www.rfc-editor.org/rfc/rfc5869.html", "Review purpose-bound HKDF context.",
                    "Bind derived keys to their distinct protocol, role and purpose.", "medium"),
    "randomness-source": (NIST_KEYS, "Cryptographic randomness uses a CSPRNG or managed provider.",
                           "Use the provider's supported cryptographic randomness API.", "high"),
    "tls-minimum": ("https://www.rfc-editor.org/rfc/rfc8996.html", "Review the minimum supported TLS version.",
                    "Set a minimum of TLS 1.2 or TLS 1.3 as the deployment permits.", "high"),
    "tls-version-range": (TLS_BCP, "Declared minimum and maximum must form a valid range.",
                           "Correct the configured protocol range and review the effective settings.", "medium"),
    "tls-role": (TLS_BCP, "The endpoint role determines the peer verification checks.",
                 "Identify the client or server role and the corresponding peer trust policy.", "medium"),
    "tls-client-auth": (TLS_BCP, "Review the TLS client authentication mode and verification policy.",
                         "Confirm the protocol's peer authentication and identity verification requirements.", "high"),
    "tls12-key-exchange": ("https://www.rfc-editor.org/rfc/rfc10015.html", "Review TLS 1.2 key exchange against the current ECDHE-focused profile.",
                            "Disable obsolete suites and review the effective forward-secrecy policy.", "high"),
    "tls12-aead-profile": (TLS_BCP, "This TLS review profile prefers AEAD suites for TLS 1.2.",
                           "Prefer AEAD suites and document protocol requirements for exceptions.", "medium"),
    "supplied-test-result": (STORAGE, "Imported outcomes describe stated test results.",
                             "Confirm the test's scope, expectation and execution evidence in the authorized environment.", "medium"),
}

AEAD = {"aes-gcm", "chacha20-poly1305", "aes-gcm-siv"}
FITS = {
    "encryption": AEAD | {"aes-cbc", "aes-ctr"},
    "signature": {"rsa-pss", "rsa-pkcs1-v1_5", "ecdsa-p256", "ed25519"},
    "signature-verification": {"rsa-pss", "rsa-pkcs1-v1_5", "ecdsa-p256", "ed25519"},
    "mac": {"hmac-sha256", "hmac-sha384", "hmac-sha512"},
    "security-digest": {"sha256", "sha384", "sha512"},
    "checksum": {"sha256", "sha384", "sha512", "sha1", "md5"},
    "password-storage": {"argon2id", "pbkdf2-sha256", "scrypt", "bcrypt"},
    "key-derivation": {"hkdf-sha256"},
    "key-agreement": {"x25519"},
    "randomness": {"csprng"},
    "transport": {"tls"},
}
KEY_ROLES = {"encryption": "encryption", "signature": "signature", "signature-verification": "signature",
             "mac": "mac", "key-agreement": "agreement", "key-derivation": "derivation"}


def _member(value, allowed):
    return None if value in (None, "unknown") else value in allowed


def _threshold(value, minimum):
    return None if value is None else value >= minimum


def _both(*checks):
    return False if False in checks else None if None in checks else True


def _any(checks):
    rows = tuple(checks)
    return True if True in rows else None if None in rows else False


class Review:
    def __init__(self, doc, evidence):
        self.data = {}
        for section in ("keys", "operations", "synthetic_nonce_observations", "test_results"):
            indexed(doc[section], section)
            self.data[section] = {
                row["id"]: {**row, "evidence_ids": [
                    evidence.add(f"/{section}/{i}", f"Declared {section} record {row['id']}")]}
                for i, row in enumerate(doc[section])
            }
        operations = self.data["operations"]
        for row in operations.values():
            if row["key_id"] is not None and row["key_id"] not in self.data["keys"]:
                raise ValueError("operation references an unknown key ID")
        for section in ("synthetic_nonce_observations", "test_results"):
            for row in self.data[section].values():
                operation = operations.get(row["operation_id"])
                if operation is None:
                    raise ValueError(f"{section} references an unknown operation")
                if section == "synthetic_nonce_observations" and (
                    operation["key_id"] is None or operation["algorithm"] not in AEAD or operation["purpose"] != "encryption"
                    or operation["settings"].get("aead_direction") == "open"
                ):
                    raise ValueError("synthetic nonce observations require a keyed AEAD encryption operation")
        self.checks = []

    def check(self, rule, outcome, records, *, source=None):
        reference, description, remedy, priority = RULES[rule]
        ids = sorted({r["id"] for r in records})
        refs = sorted({ref for row in records for ref in row["evidence_ids"]})
        self.checks.append({
            "id": "CRY-" + digest(canonical([rule, ids]))[:16],
            "rule": rule, "subjects": ids, "result": "unknown" if outcome is None else "consistent" if outcome else "observed",
            "priority": priority, "reference": source or reference, "description": description, "remediation": remedy,
            "evidence_ids": refs,
        })

    def check_operation(self, operation):
        purpose, name = operation["purpose"], operation["algorithm"]
        settings, provider = operation["settings"], operation["provider"]

        def check(rule, result, **options):
            self.check(rule, result, [operation], **options)
        check("primitive-fit", None if name in ("other", None) else name in FITS[purpose])
        if name in ("other", None) or name not in FITS[purpose]:
            return
        check("provider-version", True if provider["name"] not in ("other", "unknown") and provider["version"] else None)
        if purpose in KEY_ROLES and purpose != "key-derivation":
            check("key-reference", True if operation["key_id"] else None)
        if name in AEAD:
            allowed = {"aes-gcm": {128, 192, 256}, "chacha20-poly1305": {256}, "aes-gcm-siv": {128, 256}}[name]
            source = (CHACHA_SPEC if name == "chacha20-poly1305" else
                      "https://www.rfc-editor.org/rfc/rfc8452.html" if name == "aes-gcm-siv" else AEAD_SPEC)
            check("aead-key-size", _member(settings.get("key_bits"), allowed), source=source)
            check("aead-nonce-size", _member(settings.get("nonce_bits"), {96}), source=source)
            check("aead-tag-size", _member(settings.get("tag_bits"), {128}), source=source)
            direction = settings.get("aead_direction")
            if direction != "open":
                check("nonce-strategy", _member(settings.get("nonce_strategy"),
                                               {"counter", "system-random", "protocol-managed"}), source=source)
                check("nonce-uniqueness", settings.get("uniqueness_evidenced"), source=source)
            if direction != "seal":
                check("aead-open-auth", settings.get("tag_verified_before_use"), source=source)
        if name in ("aes-cbc", "aes-ctr"):
            check("encryption-authentication", _member(settings.get("authentication_order"), {"encrypt-then-mac"}))
        if name in ("rsa-pss", "rsa-pkcs1-v1_5"):
            check("rsa-key-size", _threshold(settings.get("key_bits"), 2048))
        if name in ("rsa-pss", "rsa-pkcs1-v1_5", "ecdsa-p256"):
            check("signature-hash", _member(settings.get("signature_hash"), {"sha256", "sha384", "sha512"}))
        if purpose == "password-storage":
            check("password-salt", _member(settings.get("password_salt"), {"per-record-random"}))
            factor = settings.get("work_factor")
            if name == "argon2id":
                cost = _any(
                    _both(_threshold(factor, iterations), _threshold(settings.get("memory_kib"), memory),
                          _threshold(settings.get("parallelism"), 1))
                    for memory, iterations in ((47104, 1), (19456, 2), (12288, 3), (9216, 4), (7168, 5))
                )
            elif name == "pbkdf2-sha256":
                cost = _threshold(factor, 600_000)
            elif name == "bcrypt":
                cost = _threshold(factor, 10)
            else:
                cost = _any(
                    _both(_threshold(factor, n), _threshold(settings.get("block_size"), 8),
                          _threshold(settings.get("parallelism"), p))
                    for n, p in ((2**17, 1), (2**16, 2), (2**15, 3), (2**14, 5), (2**13, 10))
                )
                if factor is not None and factor & (factor - 1):
                    cost = False
            check("password-cost", cost)
        if purpose == "key-derivation":
            check("kdf-context", settings.get("purpose_bound_context"))
        if purpose == "randomness":
            check("randomness-source", _member(settings.get("random_source"), {"system-csprng", "managed-provider"}))
        if purpose == "transport":
            self.check_tls(operation)

    def check_tls(self, operation):
        s = operation["settings"]
        lower, upper = s.get("tls_min"), s.get("tls_max")
        minimum = TLS_VERSIONS.index(lower) if lower else None
        maximum = TLS_VERSIONS.index(upper) if upper else None
        self.check("tls-minimum", _threshold(minimum, 3), [operation])
        self.check("tls-version-range", minimum <= maximum if minimum is not None and maximum is not None else None,
                   [operation])
        self.check("tls-role", True if s.get("tls_role") else None, [operation])
        if s.get("tls_role") == "client":
            auth = s.get("tls_auth")
            if auth == "certificate":
                result = _both(s.get("peer_certificate_verified"), s.get("peer_identity_verified"))
            else:
                result = None  # PSK identity policy is reviewed against its protocol.
            self.check("tls-client-auth", result, [operation])
        if minimum is not None and minimum <= 3 and (maximum is None or maximum >= 3):
            exchange = _member(s.get("tls12_key_exchange"), {"ecdhe"})
            self.check("tls12-key-exchange", None if s.get("tls12_key_exchange") == "other" else exchange, [operation])
            self.check("tls12-aead-profile", s.get("tls12_aead_only"), [operation])

    def run(self):
        keys, ops = self.data["keys"], self.data["operations"]
        for key in keys.values():
            self.check("key-storage", _member(key["storage"], {"kms", "hsm", "keystore"}), [key])
            self.check("key-generation", _member(key["generation"], {"system-csprng", "managed-provider"}), [key])
            self.check("key-rotation", _member(key["rotation"], {"documented-policy"}), [key])
        roles = defaultdict(list)
        for op in ops.values():
            self.check_operation(op)
            if op["key_id"] and op["purpose"] in KEY_ROLES:
                roles[op["key_id"]].append(op)
        for key, group in roles.items():
            if len({KEY_ROLES[op["purpose"]] for op in group}) > 1:
                self.check("key-role-separation", False, [keys[key], *group])
        seen = defaultdict(list)
        for row in self.data["synthetic_nonce_observations"].values():
            op = ops[row["operation_id"]]
            seen[(op["algorithm"], op["key_id"], row["nonce_label"])].append(row)
        for (algorithm, key, _), rows in seen.items():
            if len(rows) > 1:
                source = (CHACHA_SPEC if algorithm == "chacha20-poly1305" else
                          "https://www.rfc-editor.org/rfc/rfc8452.html" if algorithm == "aes-gcm-siv" else AEAD_SPEC)
                self.check("synthetic-nonce-repeat", False, [keys[key], *rows], source=source)
        for row in self.data["test_results"].values():
            outcome = {"pass": True, "fail": False, "inconclusive": None}[row["outcome"]]
            self.check("supplied-test-result", outcome, [row, ops[row["operation_id"]]])
        return {
            "crypto-inventory.json": {"schema_version": SCHEMA_VERSION,
                **{name: list(self.data[name].values()) for name in ("keys", "operations", "synthetic_nonce_observations")}},
            "spec-mapping.json": {"schema_version": SCHEMA_VERSION,
                                  "checks": sorted(self.checks, key=lambda row: (row["result"] == "consistent", row["id"]))},
        }
