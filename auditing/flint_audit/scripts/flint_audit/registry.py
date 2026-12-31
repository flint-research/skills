"""Load routing data from the capability registry and reject unsafe routing graphs."""

from __future__ import annotations

import re
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from . import BUNDLE, PLUGIN_ID
from .records import AuditError, read_json

STAGES = ("map", "review", "change", "verify", "report")


class Registry:
    def __init__(self, path: Path | None = None):
        self.data = read_json(path or BUNDLE / "capability-registry.json")
        self.plugins = {row["id"]: row for row in self.data["plugins"]}
        if PLUGIN_ID not in self.plugins:
            raise AuditError("the capability registry has no flint-audit entry")
        self._acyclic({key: row["dependencies"] for key, row in self.plugins.items()}, "plugin dependency")
        self.specialists = {}
        for name in self.plugins[PLUGIN_ID]["dependencies"]:
            row = self.plugins[name]
            domain = row["routing"]["domain"]
            if domain in self.specialists:
                raise AuditError(f"two plugins claim the {domain} domain")
            for capability in row["capabilities"]:
                if capability["routing"]["stage"] not in STAGES:
                    raise AuditError(f"{capability['id']} cannot be routed as a specialist stage")
                for signal in (*capability["routing"].get("when", ()), *capability["routing"].get("requires", ())):
                    if signal not in row["routing"]["signals"]:
                        raise AuditError(f"{capability['id']} uses the undefined signal {signal}")
            for signal in row["routing"]["signals"].values():
                if "content" in signal:
                    re.compile(signal["content"])
            self.specialists[domain] = row
        self._acyclic({key: row["routing"]["after"] for key, row in self.specialists.items()}, "domain order")

    @staticmethod
    def _acyclic(graph, label):
        missing = {ref for refs in graph.values() for ref in refs} - graph.keys()
        if missing:
            raise AuditError(f"{label} refers to missing entries: {', '.join(sorted(missing))}")
        try:
            TopologicalSorter(graph).prepare()
        except CycleError as error:
            raise AuditError(f"{label} contains a cycle: {' -> '.join(error.args[1])}") from None

    def waves(self, domains) -> list[list[str]]:
        """Group domains so each wave only depends on earlier waves."""
        order = TopologicalSorter({d: [a for a in self.specialists[d]["routing"]["after"] if a in domains] for d in domains})
        order.prepare()
        waves = []
        while order.is_active():
            ready = sorted(order.get_ready(), key=list(self.specialists).index)
            waves.append(ready)
            order.done(*ready)
        return waves

    def package(self, domain: str) -> Path:
        return BUNDLE / self.specialists[domain]["path"]
