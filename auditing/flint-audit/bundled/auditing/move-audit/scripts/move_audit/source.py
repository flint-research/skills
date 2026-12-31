"""Conservative lexical inventory for Move modules and declarations."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from .records import canonical, digest

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
LEX = re.compile(r'//|/\*|"|[A-Za-z_][A-Za-z0-9_]*|0[xX][0-9A-Fa-f]+|[0-9]+|::|\S')
COMMENT = re.compile(r"/\*|\*/")
STRING = re.compile(r'[^"\\]*(?:\\[\s\S][^"\\]*)*"')
MODULE_ADDR = re.compile(r"0[xX][0-9a-fA-F]{1,64}")
GROUPS = {"(": ")", "[": "]", "{": "}"}
ABILITIES = frozenset(("copy", "drop", "store", "key"))
SUI = {
    "transfer": "object-transfer", "public_transfer": "object-transfer",
    "share_object": "object-sharing", "public_share_object": "object-sharing",
    "freeze_object": "object-freeze", "public_freeze_object": "object-freeze",
    "party_transfer": "object-transfer", "public_party_transfer": "object-transfer",
    "receive": "object-receive", "public_receive": "object-receive",
    "authorize_upgrade": "upgrade-authority", "commit_upgrade": "upgrade-authority",
    "make_immutable": "upgrade-authority", "sender": "sender-reference",
}
APTOS = {
    "move_to": "global-publish", "move_from": "global-remove", "borrow_global": "global-read",
    "borrow_global_mut": "global-write", "exists": "global-existence",
    "address_of": "signer-reference", "create_resource_account": "resource-account",
    "create_signer_with_capability": "signer-capability", "generate_signer": "signer-capability",
    "generate_transfer_ref": "object-authority", "generate_extend_ref": "object-authority",
    "generate_delete_ref": "object-authority", "transfer_with_ref": "object-transfer",
    "publish_package_txn": "package-publication",
}
AUTHORITY_NAMES = {
    "UpgradeCap": "upgrade", "TreasuryCap": "mint-burn", "DenyCap": "deny-list", "DenyCapV2": "deny-list",
    "TransferPolicyCap": "transfer-policy", "SignerCapability": "signer",
    "ConstructorRef": "object-construction", "TransferRef": "object-transfer",
    "ExtendRef": "object-extension", "DeleteRef": "object-deletion",
    "MintRef": "mint", "BurnRef": "burn", "MutateMetadataRef": "metadata",
}


@dataclass(frozen=True)
class Token:
    value: str
    start: int
    end: int


def _tokens(text):
    pos = 0
    out = []
    while match := LEX.search(text, pos):
        value = match[0]
        start, end = match.span()
        if value == "//":
            newline = text.find("\n", end)
            end = len(text) if newline < 0 else newline
        elif value == "/*":
            depth = 1
            while depth and (part := COMMENT.search(text, end)):
                end = part.end()
                depth += 1 if part[0] == "/*" else -1
            if depth:
                end = len(text)
        elif value == '"':
            rest = STRING.match(text, end)
            end = rest.end() if rest else len(text)
            out.append(Token('""', start, end))
        else:
            out.append(Token(value, start, end))
        pos = end
    return out


def _groups(tokens):
    stack, end = [], {}
    for index, token in enumerate(tokens):
        value = token.value
        if value in GROUPS:
            stack.append((index, GROUPS[value]))
        elif stack and value == stack[-1][1]:
            begin, _ = stack.pop()
            end[begin] = index
    return end


def _angle(values, start, limit):
    depth = 0
    for i in range(start, limit):
        if values[i] == "<":
            depth += 1
        elif values[i] == ">":
            depth -= 1
            if depth == 0:
                return i + 1
        elif values[i] in ("{", "}", ";"):
            break
    return start


def _split(values, groups, start, end):
    pos, anchor = start, start
    while pos < end:
        if pos in groups and groups[pos] < end:
            pos = groups[pos] + 1
            continue
        if values[pos] == "<":
            close = _angle(values, pos, end)
            if close > pos:
                pos = close
                continue
        if values[pos] == ",":
            if anchor < pos:
                yield anchor, pos
            anchor = pos + 1
        pos += 1
    if anchor < end:
        yield anchor, end


def _type(values):
    result = "&mut " + "".join(values[2:]) if values[:2] == ["&", "mut"] else "".join(values)
    if len(result) > 1024:
        raise ValueError("Move type spelling exceeds the lexical limit")
    return result


def module_address(value):
    if MODULE_ADDR.fullmatch(value):
        return f"0x{int(value, 16):x}"
    if NAME.fullmatch(value):
        return value
    raise ValueError("invalid Move module address")


class Scanner:
    def __init__(self, file, dialect, book):
        self.file, self.dialect, self.book = file, dialect, book
        self.tokens = _tokens(file.text)
        self.vals = [t.value for t in self.tokens]
        self.groups = _groups(self.tokens)
        self.lines = [m.start() for m in re.finditer("\n", file.text)]

    def cite(self, start, end, description):
        left = bisect.bisect_left(self.lines, self.tokens[start].start) + 1
        right = bisect.bisect_left(self.lines, self.tokens[max(start, end - 1)].end - 1) + 1
        return [self.book.span(self.file, left, right, description)]

    def _layouts(self, start, end):
        rows = []
        for index, (a, b) in enumerate(_split(self.vals, self.groups, start, end)):
            values = self.vals[a:b]
            if len(values) >= 3 and values[1] == ":" and NAME.fullmatch(values[0]):
                rows.append({"name": values[0], "type": _type(values[2:]), "evidence_ids": self.cite(a, b, "Named layout field")})
            else:
                rows.append({"name": str(index), "type": _type(values), "evidence_ids": self.cite(a, b, "Positional layout field")})
        return rows

    def _abilities(self, start, end):
        if start >= end or self.vals[start] != "has":
            return []
        return sorted(set(self.vals[start + 1:end]) & ABILITIES)

    def layout(self, module, start, pos, end):
        labels, groups = self.vals, self.groups
        kind, name = labels[pos:pos + 2]
        at = pos + 2
        if at < end and labels[at] == "<":
            at = _angle(labels, at, end)
        body = at
        while body < end and labels[body] not in ("{", "(", ";", "}"):
            body += 1
        if body >= end or labels[body] == "}" or labels[body] in ("(", "{") and body not in groups:
            return None, pos + 2
        tail = groups[body] + 1 if body in groups else body + 1
        trailing = tail
        if tail < end and labels[tail] == "has":
            while trailing < end and labels[trailing] not in (";", "}"):
                trailing += 1
        abilities = self._abilities(at, body) or self._abilities(tail, trailing)
        fields, variants = [], []
        if body in groups and kind == "struct":
            fields = self._layouts(body + 1, groups[body])
        elif body in groups and kind == "enum":
            for a, b in _split(labels, groups, body + 1, groups[body]):
                if NAME.fullmatch(labels[a]):
                    entries = self._layouts(a + 2, groups[a + 1]) if a + 1 in groups else []
                    variants.append({"name": labels[a], "fields": entries, "evidence_ids": self.cite(a, b, "Enum variant")})
        return ({
            "module": module, "name": name, "kind": kind, "abilities": abilities,
            "generic_sha256": digest(canonical(labels[pos + 2:at])),
            "fields": fields, "variants": variants,
            "evidence_ids": self.cite(start, body + 1, f"Declared {kind} {name}"),
        }, max(tail, trailing))

    def function(self, module, start, pos, end, modifiers, test_only, view):
        labels, groups = self.vals, self.groups
        name = labels[pos + 1]
        at = pos + 2
        if at < end and labels[at] == "<":
            at = _angle(labels, at, end)
        if at >= end or labels[at] != "(" or at not in groups or groups[at] >= end:
            return None, [], pos + 2
        close = groups[at]
        params, hints = [], set()
        for a, b in _split(labels, groups, at + 1, close):
            fields = labels[a:b]
            colon = fields.index(":") if ":" in fields else -1
            name_part = fields[colon - 1] if colon >= 1 and NAME.fullmatch(fields[colon - 1]) else None
            ty = fields[colon + 1:] if colon >= 0 else fields
            hints.update(AUTHORITY_NAMES[t] for t in ty if t in AUTHORITY_NAMES)
            if any(t.endswith(("Cap", "Capability")) and t not in AUTHORITY_NAMES for t in ty):
                hints.add("possible-custom-capability")
            if "signer" in ty:
                hints.add("signer-type")
            params.append({"name": name_part, "type": _type(ty),
                           "reference": "mutable" if ty[:2] == ["&", "mut"] else "immutable" if ty[:1] == ["&"] else "value",
                           "evidence_ids": self.cite(a, b, "Declared function parameter")})
        body = close + 1
        while body < end and labels[body] not in ("{", "}", ";"):
            body += 1
        tail = groups[body] + 1 if body in groups else min(body + 1, end)
        result = labels[close + 1:body]
        idx = result.index("acquires") if "acquires" in result else len(result)
        acquires = [token for token in result[idx + 1:] if NAME.fullmatch(token)]
        visibility = next((v for v in modifiers if v in ("public", "friend", "package")), "private")
        record = {
            "module": module, "name": name, "visibility": visibility, "entry": "entry" in modifiers,
            "view_attribute": view, "native": "native" in modifiers, "test_only": test_only,
            "parameters": params, "signature_sha256": digest(canonical([labels[pos + 2:at], result[:idx]])),
            "acquires": acquires, "authority_type_hints": sorted(hints),
            "evidence_ids": self.cite(start, body, f"Declared function {name}"),
        }
        markers = self._markers(module, name, body + 1, tail - 1, test_only) if body in groups else []
        return record, markers, tail

    def _markers(self, module, fn, start, end, test_only):
        markers = []
        lookup = SUI if self.dialect == "sui" else APTOS
        for i in range(start, end):
            value = self.vals[i]
            if value not in lookup:
                continue
            after = i + 1
            if after < end and self.vals[after] == "<":
                after = _angle(self.vals, after, end)
            if after < end and self.vals[after] == "(":
                markers.append({"module": module, "function": fn, "primitive": value, "kind": lookup[value],
                                "test_only": test_only, "evidence_ids": self.cite(i, after + 1, f"Lexical marker {value}")})
        return markers

    def collect(self):
        vals, groups = self.vals, self.groups
        found = {"modules": [], "functions": [], "layouts": [], "markers": [], "friends": []}
        i, total = 0, len(vals)
        while i + 4 < total:
            if vals[i] != "module" or vals[i + 2] != "::" or not NAME.fullmatch(vals[i + 3]):
                i += 1
                continue
            address = module_address(vals[i + 1])
            module = f"{address}::{vals[i + 3]}"
            body = i + 4
            if vals[body] == "{" and body in groups:
                limit = groups[body]
            elif vals[body] == ";":
                limit = total
            else:
                i += 1
                continue
            found["modules"].append({"module": module, "evidence_ids": self.cite(i, body + 1, "Move module declaration")})
            self._members(module, body + 1, limit, found)
            i = limit + 1
        return found

    def _members(self, module, i, end, found):
        vals, groups = self.vals, self.groups
        while i < end:
            start = i
            attributes = set()
            while i + 1 < end and vals[i:i + 2] == ["#", "["] and i + 1 in groups:
                stop = groups[i + 1]
                if stop > i + 2:
                    attributes.add(vals[i + 2])
                i = stop + 1
            modifiers = set()
            while i < end and vals[i] in ("public", "entry", "native", "inline", "macro"):
                if vals[i] == "public" and i + 1 in groups and vals[i + 1] == "(":
                    stop = groups[i + 1]
                    if i + 2 < stop and vals[i + 2] in ("package", "friend"):
                        modifiers.add(vals[i + 2])
                    i = stop + 1
                else:
                    modifiers.add(vals[i])
                    i += 1
            if i + 1 < end and vals[i] in ("fun", "struct", "enum") and NAME.fullmatch(vals[i + 1]):
                if vals[i] == "fun":
                    record, markers, i = self.function(module, start, i, end, modifiers,
                                                       bool(attributes & {"test", "test_only"}), "view" in attributes)
                    if record:
                        found["functions"].append(record)
                        found["markers"].extend(markers)
                elif attributes & {"test", "test_only"}:
                    _, i = self.layout(module, start, i, end)
                else:
                    record, i = self.layout(module, start, i, end)
                    if record:
                        found["layouts"].append(record)
            elif i + 4 < end and vals[i] == "friend" and vals[i + 2] == "::" and vals[i + 4] == ";":
                if NAME.fullmatch(vals[i + 3]) and (NAME.fullmatch(vals[i + 1]) or MODULE_ADDR.fullmatch(vals[i + 1])):
                    found["friends"].append({"module": module, "friend": f"{module_address(vals[i + 1])}::{vals[i + 3]}",
                                             "evidence_ids": self.cite(i, i + 5, "Declared friend module")})
                i += 5
            else:
                i = groups.get(i, i) + 1
