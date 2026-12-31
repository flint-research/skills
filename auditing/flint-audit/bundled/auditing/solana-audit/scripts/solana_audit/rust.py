"""Conservative lexical inventory for Rust and common Anchor source declarations."""

from __future__ import annotations

import bisect
import re

from .idl import address
from .records import Evidence, File

TOKEN = re.compile(r"""//|/\*|(?:br|cr|r)(?P<hashes>#{0,255})"|(?:b|c)?"|(?:b)?'(?:\\.|[^'\\\r\n])'""")
STRING_END = re.compile(r'[^"\\]*(?:\\[\s\S][^"\\]*)*"')
COMMENT = re.compile(r"/\*|\*/")
ACCOUNTS = re.compile(r"#\s*\[\s*derive\s*\([^)]*\bAccounts\b[^)]*\)\s*\]\s*")
STRUCT = re.compile(r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+(\w+)(?:\s*<[^{}]*?>)?\s*\{")
FIELD = re.compile(r"(?:pub(?:\s*\([^)]*\))?\s+)?([A-Za-z_]\w*)\s*:\s*(.+)", re.S)
MODULE = re.compile(r"#\s*\[\s*program\s*\]\s*(?:pub\s+)?mod\s+(\w+)\s*\{")
FUNCTION = re.compile(r"\bpub\s+fn\s+(\w+)(?:\s*<[^{}]*?>)?\s*\(")
CONTEXT = re.compile(r"\bContext\s*<\s*(?:'\w+\s*,\s*)*([A-Za-z_]\w*)")
CPI = re.compile(r"\b(invoke_signed|invoke|CpiContext\s*::\s*new_with_signer|CpiContext\s*::\s*new)\s*\(")
NATIVE = re.compile(r"\b(entrypoint\s*!|(?:next_account_info|is_signer|is_writable|try_from_slice|remaining_accounts)\b)")
DECLARE = re.compile(r'\bdeclare_id\s*!\s*\(\s*"([1-9A-HJ-NP-Za-km-z]{32,44})"')
FIELD_TYPE = re.compile(r"\b(AccountLoader|InterfaceAccount|UncheckedAccount|SystemAccount|AccountInfo|"
                        r"Account|Signer|Program|Interface|Sysvar)\b")
ATTR_START = re.compile(r"\s*#\s*\[")
OWNER_RULES = {
    "Account": "typed-owner", "AccountLoader": "typed-owner", "InterfaceAccount": "typed-owner-set",
    "SystemAccount": "system-program-owner", "Program": "typed-executable-program",
    "Interface": "typed-executable-program-set", "Sysvar": "typed-sysvar",
}
CONTROL = re.compile(r"(?:[A-Za-z_]\w*::)?[A-Za-z_]\w*")
DELIMS = {"(": ")", "[": "]", "{": "}"}


def mask(text: str) -> str:
    """Replace comments and literals with spaces while retaining offsets and newlines."""
    chunks = []
    pos = 0
    while match := TOKEN.search(text, pos):
        start, end = match.span()
        chunks.append(text[pos:start])
        token = match.group()
        if token == "//":
            nl = text.find("\n", end)
            end = len(text) if nl < 0 else nl
        elif token == "/*":
            depth = 1
            while depth and (comment := COMMENT.search(text, end)):
                end = comment.end()
                depth += 1 if comment.group() == "/*" else -1
            if depth:
                end = len(text)
        elif match["hashes"] is not None:
            ending = '"' + match["hashes"]
            index = text.find(ending, end)
            end = len(text) if index < 0 else index + len(ending)
        elif token.endswith('"'):
            quoted = STRING_END.match(text, end)
            end = quoted.end() if quoted else len(text)
        chunks.append(re.sub(r"[^\n\r]", " ", text[start:end]))
        pos = end
    chunks.append(text[pos:])
    return "".join(chunks)


def closing(text: str, start: int) -> int | None:
    stack = [DELIMS[text[start]]]
    for index in range(start + 1, len(text)):
        char = text[index]
        if char in DELIMS:
            stack.append(DELIMS[char])
        elif char == stack[-1]:
            stack.pop()
            if not stack:
                return index
    return None


def parts(text: str, start: int, end: int):
    """Yield member or attribute offsets, splitting commas outside groups and generics."""
    stack = []
    segment = start
    for i in range(start, end):
        char = text[i]
        if char in DELIMS:
            stack.append(DELIMS[char])
        elif char == "<" and (not stack or stack[-1] == ">") and i > start and (
            text[i - 1].isalnum() or text[i - 1] in "_:>"
        ):
            stack.append(">")
        elif stack and char == stack[-1]:
            stack.pop()
        elif char == "," and not stack:
            yield segment, i
            segment = i + 1
    if segment < end:
        yield segment, end


class Source:
    def __init__(self, file: File, book: Evidence):
        self.file = file
        self.book = book
        self.text = mask(file.text)
        self.newlines = [m.start() for m in re.finditer("\n", self.text)]

    def cite(self, start, end, observation):
        return self.book.span(self.file, bisect.bisect_left(self.newlines, start) + 1,
                              bisect.bisect_left(self.newlines, max(start, end - 1)) + 1, observation)

    def attributes(self, start, end):
        names = []
        pos = start
        while (attr := ATTR_START.match(self.text, pos, end)) is not None:
            i = closing(self.text, attr.end() - 1)
            if i is None or i >= end:
                return names, pos
            account = self.text[attr.end():i].lstrip()
            if re.match(r"account\s*\(", account):
                offset = self.text.find("(", attr.end(), i)
                end_paren = closing(self.text, offset)
                if end_paren is None or end_paren > i:
                    return names, pos
                for a, b in parts(self.text, offset + 1, end_paren):
                    m = CONTROL.match(self.text[a:b].lstrip())
                    if m:
                        names.append(m[0])
            pos = i + 1
        return sorted(set(names)), pos

    def fields(self, start, end):
        fields = []
        for a, b in parts(self.text, start, end):
            constraints, field_start = self.attributes(a, b)
            if not (match := FIELD.fullmatch(self.text[field_start:b].strip())):
                continue
            name, raw_type = match.groups()
            hint = FIELD_TYPE.search(raw_type)
            wrapper = hint[0] if hint else None
            # Report declared wrapper information. Program identities are symbolic at this stage.
            used_type = re.search(r"\b(?:TokenInterface|Token2022|Token|AssociatedToken|System)\b", raw_type)
            fields.append({
                "name": name, "wrapper": wrapper,
                "program_type": used_type[0] if wrapper in ("Program", "Interface") and used_type else None,
                "nested_context": raw_type if not wrapper and re.fullmatch(r"[A-Za-z_]\w*", raw_type) else None,
                "constraints": constraints,
                "owner_rule_hint": "explicit-owner-constraint" if "owner" in constraints else OWNER_RULES.get(wrapper),
                "signer": wrapper == "Signer" or "signer" in constraints,
                "writable": bool(set(constraints) & {"mut", "init", "init_if_needed", "realloc", "close", "zero"}),
                "optional": bool(re.search(r"\bOption\s*<", raw_type)),
                "evidence_ids": [self.cite(a, b, f"Declared account field {name}")],
            })
        return fields

    def collect(self):
        text = self.text
        programs, instructions, contexts, cpis, native = [], [], [], [], []
        handler_bodies = []
        for call in re.finditer(r"\bdeclare_id\s*!\s*\(", text):
            original = DECLARE.match(self.file.text, call.start())
            if original:
                try:
                    value = address(original[1])
                except ValueError:
                    continue
                programs.append({"address": value, "evidence_ids": [
                    self.cite(call.start(), original.end(), "Declared Solana program ID")
                ]})
        for marker in ACCOUNTS.finditer(text):
            _, start = self.attributes(marker.end(), len(text))
            match = STRUCT.match(text, start)
            if match and (end := closing(text, match.end() - 1)) is not None:
                contexts.append({"name": match[1], "fields": self.fields(match.end(), end),
                                 "evidence_ids": [self.cite(marker.start(), match.end(), f"Accounts context {match[1]}")]})
        for mod in MODULE.finditer(text):
            end = closing(text, mod.end() - 1)
            if end is None:
                continue
            cursor, depth = mod.end(), 0
            for function in FUNCTION.finditer(text, mod.end(), end):
                # A helper or local item inside a function body is not a program instruction.
                prefix = text[cursor:function.start()]
                depth += prefix.count("{") - prefix.count("}")
                cursor = function.start()
                if depth:
                    continue
                args_end = closing(text, function.end() - 1)
                if args_end is None or args_end >= end:
                    continue
                ctx = CONTEXT.search(text, function.end(), args_end)
                body = re.compile(r"\s*(?:->\s*[\w:<>,&' ()]+)?\s*\{").match(text, args_end + 1, end)
                if ctx and body and (body_end := closing(text, body.end() - 1)) is not None and body_end < end:
                    handler_bodies.append((body.end(), body_end, ctx[1]))
                instructions.append({"name": function[1], "context": ctx[1] if ctx else None,
                                     "evidence_ids": [self.cite(function.start(), args_end + 1,
                                                               f"Anchor instruction {function[1]}")]})
        for call in CPI.finditer(text):
            name = re.sub(r"\s+", "", call[1])
            target = None
            if name.startswith("CpiContext"):
                end = closing(text, call.end() - 1)
                if end is not None:
                    first = next(parts(text, call.end(), end), (call.end(), call.end()))
                    operand = text[first[0]:first[1]].strip()
                    match = re.fullmatch(r"ctx\.accounts\.([A-Za-z_]\w*)(?:\.to_account_info\(\))?", operand)
                    target = match[1] if match else None
            handler = next((ctx for start, end, ctx in handler_bodies if start <= call.start() < end), None)
            cpis.append({
                "primitive": name, "target_account_hint": target, "handler_context": handler,
                "signer_seeds_declared": name in ("invoke_signed", "CpiContext::new_with_signer"),
                "evidence_ids": [self.cite(call.start(), call.end(), f"CPI primitive {name}")],
            })
        for hint in NATIVE.finditer(text):
            name = re.sub(r"\s+", "", hint[1])
            native.append({"marker": name, "evidence_ids": [self.cite(hint.start(), hint.end(), f"Source marker {name}")]})
        return {"program_ids": programs, "instructions": instructions, "contexts": contexts,
                "cpi_sites": cpis, "source_markers": native}
