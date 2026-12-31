"""Discover a small literal FastAPI route subset using Python's AST."""

from __future__ import annotations

import ast
from pathlib import Path

from .contracts import HTTP_METHODS, endpoint_key
from .records import digest, read_bytes, relative


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


def _string(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class Sources:
    def __init__(self, root, evidence):
        self.root, self.evidence = root, evidence
        self.loaded = {}
        self.routes = {}
        self.gaps = set()

    def load(self, filename):
        path = relative(self.root, filename)
        rel = path.relative_to(self.root).as_posix()
        if rel not in self.loaded:
            if len(self.loaded) >= 48:
                raise ValueError("source file limit reached")
            data = read_bytes(path)
            if sum(n for _, _, n in self.loaded.values()) + len(data) > 12 * 1024 * 1024:
                raise ValueError("total source byte limit reached")
            try:
                text = data.decode("utf-8")
            except UnicodeError:
                raise ValueError("source file must contain UTF-8 text") from None
            self.loaded[rel] = (text, digest(data), len(data))
        return rel, self.loaded[rel]

    def citation(self, record):
        rel, (text, sha, _) = self.load(record["path"])
        if sha != record["sha256"]:
            raise ValueError("source citation digest does not match the supplied file")
        start, end = record["start_line"], record["end_line"]
        if not 1 <= start <= end <= len(text.splitlines()) or end - start >= 100:
            raise ValueError("source citation range is invalid or longer than 100 lines")
        return self.evidence.add("input:source:" + rel, sha, {"start_line": start, "end_line": end},
                                 "Supplied policy source citation verified", kind="source")

    def _bindings(self, tree):
        names = set()
        applications = set()
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "fastapi":
                names.update(a.asname or a.name for a in node.names if a.name == "FastAPI")
            elif isinstance(node, ast.Import):
                names.update((a.asname or a.name) + ".FastAPI" for a in node.names if a.name == "fastapi")
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                if _name(node.value.func) in names:
                    applications.update(t.id for t in node.targets if isinstance(t, ast.Name))
        return applications

    def scan(self, filename):
        if Path(filename).suffix != ".py":
            raise ValueError("FastAPI discovery accepts Python source files only")
        rel, (text, sha, _) = self.load(filename)
        try:
            tree = ast.parse(text)
        except (SyntaxError, RecursionError):
            raise ValueError("supplied Python source could not be parsed") from None
        apps = self._bindings(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                "include_router", "add_api_route", "mount", "api_route",
            ):
                self.gaps.add("Mounted, router-based and dynamic FastAPI registrations require manual inventory.")
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                method = decorator.func.attr.upper()
                if method not in HTTP_METHODS or _name(decorator.func.value) not in apps:
                    continue
                path = (_string(decorator.args[0]) if decorator.args else
                        next((_string(kw.value) for kw in decorator.keywords if kw.arg == "path"), None))
                if path is None:
                    self.gaps.add("Some direct FastAPI registrations use nonliteral paths.")
                    continue
                key = endpoint_key(method, path)
                if key in self.routes:
                    self.gaps.add("Duplicate lexical FastAPI routes require manual scope review.")
                    continue
                if len(self.routes) >= 2048:
                    raise ValueError("FastAPI route limit reached")
                location = {"start_line": decorator.lineno, "end_line": decorator.end_lineno}
                ref = self.evidence.add("input:source:" + rel, sha, location,
                                        "Direct FastAPI route declaration", kind="source")
                self.routes[key] = {"evidence_ids": [ref]}
