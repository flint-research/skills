"""Reconcile an inert subset of Mermaid flowchart edges with declared flows."""

import re
from collections import defaultdict

from .model import utf8
from .records import checked_path, digest, read_bytes

HEADER = re.compile(r"(?:flowchart|graph) (?:TB|TD|BT|RL|LR)")
NAME = r"[A-Za-z][A-Za-z0-9_-]{0,47}"
EDGE = re.compile(rf"({NAME})\s+-->\s+({NAME})")
NODE = re.compile(NAME)
MAX_BYTES = 128 * 1024
MAX_LINES = 600


def reconcile(path, side, snapshot, evidence):
    if path is None:
        return [], {}
    data = read_bytes(checked_path(path), MAX_BYTES)
    lines = utf8(data).splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError("diagram exceeds the 600-line limit")
    locator = f"input:{side}:diagram"
    sha = digest(data)
    snapshot.inputs.append({"locator": locator, "path": None, "sha256": sha})
    meaningful = [(n, line.strip()) for n, line in enumerate(lines, 1)
                  if line.strip() and not (line.strip().startswith("%%") and not line.strip().startswith("%%{"))]
    if not meaningful or not HEADER.fullmatch(meaningful[0][1]):
        raise ValueError("diagram must start with a supported Mermaid flowchart header")
    pairs = defaultdict(list)
    for flow in snapshot.records("flows").values():
        pairs[(flow["from"], flow["to"])].append(flow["id"])
    nodes = snapshot.records("components")
    records, refs = [], defaultdict(list)
    for n, line in meaningful[1:]:
        justification = evidence.add(locator, sha, f"line {n}", "Reviewed supplied diagram declaration.",
                                     "diagram", "Only the supported directed-edge subset is interpreted.")
        row = {"line": n, "from": None, "to": None, "flow_ids": [], "node": None, "evidence_ids": [justification]}
        edge = EDGE.fullmatch(line)
        if edge:
            start, end = edge.groups()
            candidates = pairs[(start, end)]
            row.update({"from": start, "to": end, "flow_ids": candidates})
            row["status"] = "matched" if len(candidates) == 1 else "ambiguous" if candidates else "unmatched"
            if len(candidates) == 1:
                refs[candidates[0]].append(justification)
        elif NODE.fullmatch(line):
            row.update({"node": line, "status": "matched-node" if line in nodes else "unmatched-node"})
        else:
            row["status"] = "unparsed"
        records.append(row)
    return records, dict(refs)
