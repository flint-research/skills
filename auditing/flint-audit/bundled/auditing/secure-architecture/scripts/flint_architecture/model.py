"""Load architecture declarations and resolve their stated references."""

from dataclasses import dataclass

from .records import (
    MAX_SOURCE_BYTES,
    checked_path,
    digest,
    load_model,
    model_relative,
    read_bytes,
)
from .schema import check

GROUPS = ("zones", "components", "identities", "assets", "flows", "controls", "assumptions")
PROTOCOL_GROUPS = ("transitions", "requirements", "economic_assumptions", "failure_modes")


@dataclass(frozen=True)
class Snapshot:
    system: str
    groups: dict
    protocol: dict | None
    artifact_ref: str
    inputs: list

    def records(self, name):
        return self.groups.get(name) or (self.protocol or {}).get(name, {})


def check_links(groups, protocol):
    def require(value, collection, field):
        if value is not None and value not in collection:
            raise ValueError(f"design reference {field} names an undeclared identifier")

    for row in groups["components"].values():
        require(row["zone"], groups["zones"], "component.zone")
    for row in groups["flows"].values():
        require(row["from"], groups["components"], "flow.from")
        require(row["to"], groups["components"], "flow.to")
        require(row["identity"], groups["identities"], "flow.identity")
        for asset in row["assets"]:
            require(asset, groups["assets"], "flow.assets")
    if protocol is not None:
        states = set(protocol["states"])
        require(protocol["initial_state"], states, "protocol.initial_state")
        for row in protocol["transitions"].values():
            require(row["from"], states, "transition.from")
            require(row["to"], states, "transition.to")
            require(row["actor"], groups["identities"], "transition.actor")
            for asset in row["assets"]:
                require(asset, groups["assets"], "transition.assets")
    scopes = {"flow": groups["flows"], "transition": (protocol or {}).get("transitions", {}),
              "requirement": (protocol or {}).get("requirements", {})}
    for row in groups["controls"].values():
        require(row["target"], scopes[row["scope"]], "control.target")


class SourceMappings:
    def __init__(self, root, side, inputs, evidence):
        self.root = checked_path(root)
        if not self.root.is_dir():
            raise ValueError("source root must be a directory")
        self.side = side
        self.inputs = inputs
        self.evidence = evidence
        self.cache = {}

    def evidence_for(self, mapping):
        path = mapping["path"]
        if path not in self.cache:
            if len(self.cache) >= 32:
                raise ValueError("source mapping exceeds the 32-file limit per design")
            data = read_bytes(model_relative(self.root, path), MAX_SOURCE_BYTES)
            content = utf8(data).replace("\r\n", "\n").replace("\r", "\n")
            count = content.count("\n") + bool(content and not content.endswith("\n"))
            locator = f"input:{self.side}:source:{len(self.cache) + 1}"
            sha = digest(data)
            self.inputs.append({"locator": locator, "path": path, "sha256": sha})
            self.cache[path] = (count, locator, sha)
        count, locator, sha = self.cache[path]
        start, end = mapping["line_start"], mapping["line_end"]
        if not start <= end <= count:
            raise ValueError("source mapping has an invalid line range")
        return self.evidence.add(locator, sha, f"lines {start}-{end}", "Read the supplied design source range.",
                                 "source", "The mapped excerpt is supplied by the submitter and requires interpretation.")


def utf8(data):
    try:
        content = data.decode("utf-8")
    except UnicodeError:
        raise ValueError("source must be UTF-8 text") from None
    if "\0" in content:
        raise ValueError("source must be UTF-8 text")
    return content


def load(path, root, side, evidence):
    raw, sha = load_model(path)
    check(raw)
    locator = f"input:{side}:design"
    inputs = [{"locator": locator, "path": None, "sha256": sha}]
    refs = SourceMappings(root, side, inputs, evidence)
    artifact = evidence.add(locator, sha, "", "Read the supplied design model.",
                            "artifact", "The design model contains declarations and assumptions about the system.")

    def collection(data, name, prefix):
        index = {}
        for i, row in enumerate(data[name]):
            row_id = row["id"]
            if row_id in index:
                raise ValueError(f"design {name} contains duplicate identifiers")
            ref = evidence.add(locator, sha, f"{prefix}/{name}/{i}", "Read the design declaration.",
                               "declaration", "This observation represents the submitter's design model.")
            ids = [ref]
            if "source" in row:
                ids.append(refs.evidence_for(row["source"]))
            if "assets" in row:
                row = {**row, "assets": sorted(row["assets"])}
            if name in {"assumptions", "economic_assumptions"}:
                row = {**row, "validation": "unvalidated"}
            index[row_id] = {**row, "evidence_ids": ids}
        return dict(sorted(index.items()))

    groups = {name: collection(raw, name, "") for name in GROUPS}
    protocol = raw.get("protocol")
    if protocol is not None:
        protocol = {**protocol, "states": sorted(protocol["states"]),
                    **{name: collection(protocol, name, "/protocol") for name in PROTOCOL_GROUPS}}
    check_links(groups, protocol)
    return Snapshot(raw["system"], groups, protocol, artifact, inputs)
