"""Lexical declarations and review markers for Tact, Tolk, and FunC."""

from __future__ import annotations

import bisect
import re
from pathlib import Path

from .records import LANGUAGES, Evidence, File, digest

IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
NUMBER = r"(?:0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})"
MARK = re.compile(r'/\*|//|\{-|;;|"')
QUOTED = re.compile(r'[^"\\]*(?:\\[\s\S][^"\\]*)*"')
GROUPS = {"(": ")", "{": "}", "[": "]"}
TACT_RECV = re.compile(r"\b(receive|external|bounced)\s*\(")
TACT_CHANNEL = {"receive": "internal", "external": "external", "bounced": "bounced"}
TOLK_RECV = {
    "onInternalMessage": "internal", "onExternalMessage": "external",
    "onBouncedMessage": "bounced", "onTickTock": "tick-tock",
}
FUNC_RECV = {"recv_internal": "internal", "recv_external": "external", "run_ticktock": "tick-tock", "main": "internal"}
CALLS = {
    "send": "send", "message": "send", "cashback": "send", "reply": "send", "forward": "send",
    "send_raw_message": "send", "sendRawMessage": "send",
    "accept_message": "accept", "acceptMessage": "accept", "acceptExternalMessage": "accept",
    "commit": "commit", "set_data": "state-write", "setContractData": "state-write",
    "get_data": "state-read", "getContractData": "state-read",
    "raw_reserve": "reserve", "nativeReserve": "reserve", "reserveToncoinsOnBalance": "reserve",
    "set_code": "code-change", "setCode": "code-change", "setTvmCode": "code-change",
}
CALL_PATTERN = re.compile(r"\b(" + "|".join(CALLS) + r")\s*\(")
SEND_MODES = {1: "pay-forwarding-fees-separately", 2: "ignore-certain-action-errors",
              16: "bounce-on-action-failure", 32: "destroy-if-zero-balance",
              64: "carry-remaining-inbound-value", 128: "carry-remaining-contract-balance"}


def _mask(text, language):
    chunks, pos = [], 0
    while match := MARK.search(text, pos):
        start, end = match.span()
        chunks.append(text[pos:start])
        token = match[0]
        if token == '"':
            rest = QUOTED.match(text, end)
            end = rest.end() if rest else len(text)
        elif token == (";;" if language == "func" else "//"):
            line_end = text.find("\n", end)
            end = len(text) if line_end < 0 else line_end
        elif token == ("{-" if language == "func" else "/*"):
            terminator = "-}" if language == "func" else "*/"
            nested = re.compile(f"{re.escape(token)}|{re.escape(terminator)}")
            depth = 1
            while depth and (item := nested.search(text, end)):
                end = item.end()
                depth += 1 if item[0] == token else -1
            if depth:
                end = len(text)
        else:
            chunks.append(token)
            pos = end
            continue
        chunks.append(re.sub(r"[^\n\r]", " ", text[start:end]))
        pos = end
    chunks.append(text[pos:])
    return "".join(chunks)


def _index_groups(text):
    stack, ends = [], {}
    for offset, char in enumerate(text):
        if char in GROUPS:
            stack.append((offset, GROUPS[char]))
        elif stack and char == stack[-1][1]:
            start, _ = stack.pop()
            ends[start] = offset
    return ends


def _split(text, start, end, groups):
    anchor, pos = start, start
    while pos < end:
        if pos in groups:
            pos = groups[pos] + 1
            continue
        if text[pos] == ",":
            yield text[anchor:pos].strip()
            anchor = pos + 1
        pos += 1
    yield text[anchor:end].strip()


def literal(expression):
    if not re.fullmatch(NUMBER, expression or ""):
        return None
    return int(expression, 16 if expression.lower().startswith("0x") else 10)


class Scanner:
    def __init__(self, file: File, book: Evidence):
        self.file, self.book = file, book
        self.language = LANGUAGES[Path(file.path).suffix.lower()]
        self.source = _mask(file.text, self.language)
        self.groups = _index_groups(self.source)
        self.newlines = [m.start() for m in re.finditer("\n", self.source)]

    def cite(self, start, end, observation):
        return [self.book.span(self.file, bisect.bisect_left(self.newlines, start) + 1,
                               bisect.bisect_left(self.newlines, max(start, end - 1)) + 1, observation)]

    def receivers(self):
        src = self.source
        if self.language == "tact":
            matches = TACT_RECV.finditer(src)
            mapping = TACT_CHANNEL
        elif self.language == "tolk":
            matches = re.finditer(r"\bfun\s+(" + "|".join(TOLK_RECV) + r")\s*\(", src)
            mapping = TOLK_RECV
        else:
            matches = re.finditer(r"(?m)^\s*[\w()_, ]+?\s+(" + "|".join(FUNC_RECV) + r")\s*\(", src)
            mapping = FUNC_RECV
        out, bodies = [], []
        for match in matches:
            end = self.groups.get(match.end() - 1)
            if end is None:
                continue
            body = re.compile(r"\s*(?:(?:impure|inline|inline_ref)\s+)*\{").match(src, end + 1)
            if not body or body.end() - 1 not in self.groups:
                continue
            selector, selector_kind, selector_digest = None, "dispatcher", None
            if self.language == "tact":
                after = src[match.end():end].strip()
                original = self.file.text[match.end():end].strip()
                typed = re.fullmatch(rf"{IDENT}\s*:\s*({IDENT})(?:\s*<\s*({IDENT})\s*>)?", after)
                if typed:
                    selector = typed[2] or typed[1]
                    selector_kind = {"Slice": "fallback", "String": "text"}.get(selector, "typed")
                elif original.startswith('"') and QUOTED.fullmatch(original[1:]):
                    selector_kind = "literal-text"
                    selector_digest = digest(original.encode())
                else:
                    selector_kind = "empty" if not after and '"' not in original else "unknown"
            channel = mapping[match[1]]
            info = {"language": self.language, "handler": match[1], "channel": channel, "selector_type": selector,
                    "selector_kind": selector_kind, "selector_sha256": selector_digest,
                    "evidence_ids": self.cite(match.start(), end + 1, f"Declared {channel} entry point")}
            out.append(info)
            bodies.append((body.end(), self.groups[body.end() - 1], info))
        return out, bodies

    def actions(self, bodies):
        out = []
        for match in CALL_PATTERN.finditer(self.source):
            start = match.end() - 1
            end = self.groups.get(start)
            if end is None:
                continue
            call, kind = match[1], CALLS[match[1]]
            if call == "message" and self.language == "tact" and re.compile(rf"\s*{IDENT}\s*\{{").match(self.source, end + 1):
                continue
            mode = None
            if call in ("send_raw_message", "sendRawMessage"):
                parts = list(_split(self.source, start + 1, end, self.groups))
                if len(parts) == 2:
                    mode = literal(parts[1])
            elif call in ("send", "message"):
                operand = self.source[start + 1:end].strip()
                if re.fullmatch(NUMBER, operand):
                    mode = literal(operand)
                else:
                    field = re.search(rf"\bmode\s*:\s*({NUMBER})(?=\s*[,}}])", operand)
                    if field:
                        mode = literal(field[1])
            if mode is not None and not 0 <= mode <= 255:
                mode = None
            owner = next((info for a, b, info in bodies if a <= match.start() < b), None)
            out.append({"language": self.language, "primitive": call, "kind": kind,
                        "handler": owner["handler"] if owner else None, "channel": owner["channel"] if owner else None,
                        "literal_mode": mode,
                        "mode_components": [name for bit, name in SEND_MODES.items() if mode is not None and mode & bit],
                        "unclassified_mode_bits": mode & ~sum(SEND_MODES) if mode is not None else None,
                        "evidence_ids": self.cite(match.start(), end + 1, f"Lexical {kind} marker {call}")})
        return out

    def layouts(self):
        if self.language == "func":
            return []
        expr = re.compile(rf"\b(contract|struct|message)\s*(?:\(\s*({NUMBER})\s*\)\s*)?({IDENT})\s*\{{")
        results = []
        for match in expr.finditer(self.source):
            start = match.end() - 1
            end = self.groups.get(start)
            if end is None:
                continue
            fields = []
            body = self.source[start + 1:end]
            pattern = re.compile(rf"(?m)^\s*({IDENT})\s*:\s*([\w<>,? ()|]+?)(?=\s*(?:[=;\n}}]|$))")
            nested = []
            index = start + 1
            while index < end:
                if self.source[index] == "{" and index in self.groups:
                    nested.append((index, self.groups[index]))
                    index = self.groups[index] + 1
                else:
                    index += 1
            openings = [a for a, _ in nested]
            for field in pattern.finditer(body):
                a, b = field.start() + start + 1, field.end() + start + 1
                nearest = bisect.bisect_right(openings, a) - 1
                if nearest >= 0 and a < nested[nearest][1]:
                    continue
                tokens = re.sub(r"\s+", "", field[2])
                fields.append({"name": field[1], "type_hint": tokens[:160],
                               "evidence_ids": self.cite(a, b, f"Declared field {field[1]}")})
            opcode = literal(match[2])
            if opcode is not None and opcode > 0xFFFFFFFF:
                opcode = None
            role = "message" if match[1] == "message" or opcode is not None else match[1]
            results.append({"language": self.language, "role": role, "name": match[3], "declared_tag": opcode,
                            "fields": fields, "evidence_ids": self.cite(match.start(), match.end(),
                                                                      f"Declared {role} {match[3]}")})
        return results

    def getters(self):
        if self.language == "func":
            candidates = re.finditer(rf"(?m)^\s*[\w()_, ]+?\s+({IDENT})\s*\(", self.source)
        else:
            candidates = re.finditer(rf"\bget\s+fun\s+({IDENT})\s*\(", self.source)
        records = []
        for match in candidates:
            end = self.groups.get(match.end() - 1)
            if end is None:
                continue
            if self.language == "func" and not re.match(r"\s*(?:(?:impure|inline|inline_ref)\s+)*method_id\b",
                                                       self.source[end + 1:]):
                continue
            signature = re.sub(r"\s+", "", self.source[match.end():end]).encode()
            records.append({"language": self.language, "name": match[1], "parameters_sha256": digest(signature),
                            "evidence_ids": self.cite(match.start(), end + 1, f"Declared getter {match[1]}")})
        return records

    def collect(self):
        receivers, bodies = self.receivers()
        return {"handlers": receivers, "actions": self.actions(bodies), "layouts": self.layouts(),
                "getters": self.getters()}
