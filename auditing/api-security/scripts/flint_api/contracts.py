"""Normalize local OpenAPI or GraphQL declarations without dereferencing outside the file."""

from __future__ import annotations

import math
import re
from urllib.parse import unquote, urlsplit

from .records import canonical, digest

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
GRAPHQL_METHODS = {"QUERY", "MUTATION", "SUBSCRIPTION"}
GQL_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]{0,127}")
ROUTE = re.compile(r"/[A-Za-z0-9._~!$&'()+,;=:@{}%/\-]{0,300}")
OAS_VERSION = re.compile(r"3\.(?:0|1)\.\d{1,3}")
BOUNDS = (
    ("minimum", "maximum"), ("minLength", "maxLength"), ("minItems", "maxItems"),
    ("minProperties", "maxProperties"),
)


def obj(value, field):
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return value


def array(value, field, limit=1024):
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"{field} must be a bounded array")
    return value


def pointer(parent, value):
    return parent + "/" + str(value).replace("~", "~0").replace("/", "~1")


def endpoint_key(method, route):
    if method in HTTP_METHODS:
        if not ROUTE.fullmatch(route) or "//" in route or route.count("{") != route.count("}"):
            raise ValueError("unsupported HTTP route template")
    elif method in GRAPHQL_METHODS:
        parts = route.split(".")
        if len(parts) != 2 or any(not GQL_NAME.fullmatch(part) for part in parts):
            raise ValueError("invalid GraphQL root-field name")
    else:
        raise ValueError("unknown operation method")
    return method, route


def endpoint_id(key):
    return "API-" + digest(canonical(key))[:16]


def _number(value):
    return type(value) in (int, float) and (type(value) is int or math.isfinite(value))


def schema_summary(doc, schema, resolver, *, budget=512):
    known = False
    conflicts, bounds = set(), set()
    agenda = [(schema, ())]
    unreviewed_ref = False
    while agenda and budget:
        budget -= 1
        node, visited = agenda.pop()
        if type(node) is bool:  # OpenAPI 3.1 JSON Schema boolean form.
            known = True
            continue
        if not isinstance(node, dict):
            continue
        if "$id" in node or "$dynamicRef" in node:
            unreviewed_ref = True
            continue
        if any(field in node for field in ("allOf", "oneOf", "anyOf", "if", "not")):
            unreviewed_ref = True
        if "$ref" in node:
            raw = node["$ref"]
            if not isinstance(raw, str) or raw in visited:
                unreviewed_ref = True
                continue
            resolved, _, status = resolver(doc, node, "")
            if status:
                unreviewed_ref = True
                continue
            agenda.append((resolved, (*visited, raw)))
            continue
        known |= bool(node)
        for minimum, maximum in BOUNDS:
            low, high = node.get(minimum), node.get(maximum)
            if _number(high):
                bounds.add(maximum)
            if _number(low) and _number(high) and low > high:
                conflicts.add(f"{minimum}>{maximum}")
        for field in ("items", "additionalProperties"):
            if isinstance(node.get(field), dict):
                agenda.append((node[field], visited))
        properties = node.get("properties")
        if isinstance(properties, dict):
            agenda.extend((child, visited) for child in properties.values())
        # Alternative branches and composed constraints require context, so a locally
        # contradictory branch alone does not get reported as a contract-wide conflict.
    return {"declared": known, "upper_bounds": sorted(bounds), "contradictions": sorted(conflicts),
            "partial": unreviewed_ref or bool(agenda)}


def resolve(doc, obj_value, location):
    active = set()
    while isinstance(obj_value, dict) and "$ref" in obj_value:
        ref = obj_value["$ref"]
        if not isinstance(ref, str) or len(ref) > 512 or not ref.startswith("#/") or ref in active or len(active) >= 16:
            return None, location, "unresolved"
        if set(obj_value) - {"$ref", "description", "summary"}:
            return None, location, "unresolved"
        active.add(ref)
        location = unquote(ref[1:])
        obj_value = doc
        for segment in location.split("/")[1:]:
            name = segment.replace("~1", "/").replace("~0", "~")
            if isinstance(obj_value, dict) and name in obj_value:
                obj_value = obj_value[name]
            elif isinstance(obj_value, list) and name.isascii() and name.isdecimal() and len(name) <= 4 and int(name) < len(obj_value):
                obj_value = obj_value[int(name)]
            else:
                return None, location, "unresolved"
    return obj_value, location, None


class Contract:
    def __init__(self, doc, sha, evidence):
        self.doc, self.sha, self.evidence = obj(doc, "contract"), sha, evidence
        self.gaps = set()
        self.rows = {}
        self.unresolved_paths = {}

    def cite(self, location, reason):
        return self.evidence.add("input:contract", self.sha, {"json_pointer": location}, reason)

    def _add(self, key, meta, location, description):
        if len(self.rows) >= 2048:
            raise ValueError("contract operation limit reached")
        if key in self.rows:
            raise ValueError("duplicate contract operation")
        self.rows[key] = {**meta, "evidence_ids": [self.cite(location, description)]}

    def _schemes(self):
        values = obj(obj(self.doc.get("components", {}), "OpenAPI components").get("securitySchemes", {}),
                     "OpenAPI security schemes")
        if len(values) > 256:
            raise ValueError("too many OpenAPI security schemes")
        out = {}
        for name, row in values.items():
            item, _, status = resolve(self.doc, row, pointer("/components/securitySchemes", name))
            if status:
                out[name] = None
                self.gaps.add("Some security scheme references could not be resolved locally.")
                continue
            entry = obj(item, "OpenAPI security scheme")
            http = entry.get("scheme")
            http = http.lower() if isinstance(http, str) else None
            position = entry.get("in")
            out[name] = {"type": entry.get("type"),
                         "in": position if position in ("header", "query", "cookie") else None,
                         "http": http if http in ("basic", "bearer", "digest") else None}
        return out

    def _security(self, op, location, schemes):
        # The complete operation array overrides the root array.
        raw = op.get("security", self.doc.get("security"))
        scope = "operation" if "security" in op else "document" if "security" in self.doc else "none"
        if raw is None and scope != "none":
            raise ValueError("OpenAPI security must be an array when present")
        source = location + "/security" if scope == "operation" else "/security" if scope == "document" else location
        if raw is None or raw == []:
            return "none-declared", scope, False, [], self.cite(source, "OpenAPI security declaration")
        entries = [obj(entry, "security alternative") for entry in array(raw, "security alternatives", 128)]
        query = False
        unknown = False
        alternatives = []
        for entry in entries:
            group = []
            for name, scopes in sorted(entry.items()):
                values = array(scopes, "security scope list", 256)
                if any(not isinstance(scope, str) for scope in values):
                    raise ValueError("invalid security scope declaration")
                scheme = schemes.get(name)
                if scheme is None or scheme["type"] not in ("apiKey", "http", "mutualTLS", "oauth2", "openIdConnect"):
                    unknown = True
                    scheme = {"type": "unresolved", "in": None, "http": None}
                query |= scheme["type"] == "apiKey" and scheme["in"] == "query"
                group.append({"type": scheme["type"], "location": scheme["in"],
                              "http_scheme": scheme["http"], "scope_count": len(values)})
            alternatives.append(group)
        decision = "anonymous-option" if any(not entry for entry in entries) else "unresolved" if unknown else "required-declared"
        return decision, scope, query, alternatives, self.cite(source, "OpenAPI security alternatives")

    def _transport(self, servers):
        choices = set()
        for server in array(servers, "OpenAPI servers", 128):
            value = obj(server, "OpenAPI server").get("url")
            if not isinstance(value, str) or len(value) > 2048:
                raise ValueError("invalid OpenAPI server URL")
            try:
                scheme = urlsplit(value).scheme.lower()
            except ValueError:
                scheme = ""
            choices.add(scheme if scheme in ("http", "https") else "unresolved")
        return sorted(choices) if choices else ["unresolved"]

    def _schemas(self, path, operation, location):
        params = {}
        references_unresolved = False
        for item in (path, operation):
            for row in array(item.get("parameters", []), "OpenAPI parameters", 256):
                node, _, status = resolve(self.doc, row, location)
                if status:
                    references_unresolved = True
                    continue
                node = obj(node, "OpenAPI parameter")
                name, position = node.get("name"), node.get("in")
                if not isinstance(name, str) or position not in ("path", "query", "header", "cookie"):
                    raise ValueError("invalid OpenAPI parameter identity")
                params[(name, position)] = node
        schemas = []
        for node in params.values():
            schemas.append(node.get("schema"))
            if "content" in node:
                content = obj(node["content"], "parameter content")
                if len(content) > 8:
                    raise ValueError("too many parameter media types")
                schemas.extend(obj(row, "parameter media type").get("schema") for row in content.values())
        body = operation.get("requestBody")
        if body is not None:
            body, _, status = resolve(self.doc, body, location + "/requestBody")
            if status:
                references_unresolved = True
            else:
                media = obj(obj(body, "OpenAPI request body").get("content", {}), "request body content")
                if len(media) > 64:
                    raise ValueError("too many request media types")
                schemas.extend(obj(item, "request media type").get("schema") for item in media.values())
        # A shared per-operation budget keeps large local reference graphs bounded.
        results = [schema_summary(self.doc, schema, resolve, budget=max(8, 1024 // max(1, len(schemas))))
                   for schema in schemas]
        return {
            "parameter_count": len(params), "request_body_declared": "requestBody" in operation,
            "request_schema_declared": any(row["declared"] for row in results),
            "schema_partial": references_unresolved or any(row["partial"] for row in results),
            "schema_contradictions": sorted({item for row in results for item in row["contradictions"]}),
            "declared_upper_bounds": sorted({item for row in results for item in row["upper_bounds"]}),
        }

    def _response_shape(self, responses, location):
        found = False
        partial = False
        for raw in responses.values():
            row, _, status = resolve(self.doc, raw, location)
            if status:
                partial = True
                continue
            if not isinstance(row, dict):
                continue
            content = obj(row.get("content", {}), "OpenAPI response content")
            if len(content) > 64:
                raise ValueError("too many response media types")
            for media in content.values():
                schema = obj(media, "response media type").get("schema")
                if isinstance(schema, dict) and "$ref" in schema:
                    schema, _, status = resolve(self.doc, schema, location)
                    partial |= bool(status)
                found |= isinstance(schema, dict) or type(schema) is bool
        return found, partial

    def openapi(self):
        doc = self.doc
        version = doc.get("openapi")
        if not isinstance(version, str) or not OAS_VERSION.fullmatch(version):
            raise ValueError("OpenAPI 3.0 or 3.1 JSON is required")
        self.format = "openapi"
        paths = obj(doc.get("paths", {}), "OpenAPI paths")
        if len(paths) > 1024:
            raise ValueError("OpenAPI path limit reached")
        schemes = self._schemes()
        for name, raw in sorted(paths.items()):
            if name.startswith("x-"):
                continue
            endpoint_key("GET", name)
            path, location, status = resolve(doc, raw, pointer("/paths", name))
            if status:
                self.gaps.add("Some OpenAPI Path Item references could not be resolved locally.")
                self.unresolved_paths[name] = self.cite(pointer("/paths", name), "OpenAPI Path Item reference unresolved")
                continue
            path = obj(path, "OpenAPI Path Item")
            for method in sorted(HTTP_METHODS):
                if method.lower() not in path:
                    continue
                op_location = pointer(location, method.lower())
                operation = obj(path[method.lower()], "OpenAPI operation")
                auth, source, query, alternatives, auth_ref = self._security(operation, op_location, schemes)
                servers = operation.get("servers", path.get("servers", doc.get("servers", [])))
                responses = obj(operation.get("responses", {}), "OpenAPI response declarations")
                if len(responses) > 128:
                    raise ValueError("too many OpenAPI response declarations")
                response_schema, response_partial = self._response_shape(responses, op_location)
                declared_responses = sorted(code for code in responses if re.fullmatch(r"(?:[1-5][0-9]{2}|[1-5]XX|default)", code))
                self._add(endpoint_key(method, name), {
                    "authentication": auth, "authentication_scope": source, "security_alternatives": alternatives,
                    "query_api_key": query, "transport_schemes": self._transport(servers),
                    "responses": declared_responses, "response_schema_declared": response_schema,
                    "response_schema_partial": response_partial,
                    "security_evidence_id": auth_ref,
                    **self._schemas(path, operation, op_location),
                }, op_location, "OpenAPI operation declaration")
                if "callbacks" in operation:
                    self.gaps.add("OpenAPI callback operations are outside the root path inventory.")
        if "webhooks" in doc:
            self.gaps.add("OpenAPI webhooks are outside the root path inventory.")
        if not self.rows:
            self.gaps.add("No root operations were recognized in the OpenAPI contract.")

    def graphql(self):
        self.format = "graphql"
        envelope = self.doc.get("data", self.doc)
        schema = obj(obj(envelope, "GraphQL export").get("__schema"), "GraphQL introspection schema")
        base = "/data/__schema" if "data" in self.doc else "/__schema"
        types = {}
        for i, raw in enumerate(array(schema.get("types"), "GraphQL types", 2048)):
            row = obj(raw, "GraphQL type")
            name = row.get("name")
            if not isinstance(name, str) or not GQL_NAME.fullmatch(name) or name in types:
                raise ValueError("invalid or duplicate GraphQL type name")
            types[name] = (row, i)
        for category in sorted(GRAPHQL_METHODS):
            root = schema.get(category.lower() + "Type")
            if root is None:
                continue
            name = obj(root, "GraphQL root type").get("name")
            if not isinstance(name, str) or name not in types:
                raise ValueError("GraphQL root type is missing from the supplied export")
            node, index = types[name]
            for i, raw in enumerate(array(node.get("fields"), "GraphQL root fields", 1024)):
                item = obj(raw, "GraphQL root field")
                field = item.get("name")
                if not isinstance(field, str) or not GQL_NAME.fullmatch(field):
                    raise ValueError("invalid GraphQL root field name")
                args = array(item.get("args", []), "GraphQL argument list", 256)
                self._add(endpoint_key(category, f"{name}.{field}"), {
                    "authentication": "unresolved", "authentication_scope": "none", "security_alternatives": [],
                    "query_api_key": False, "transport_schemes": [], "responses": [],
                    "response_schema_declared": isinstance(item.get("type"), dict), "response_schema_partial": False,
                    "security_evidence_id": None, "parameter_count": len(args),
                    "request_body_declared": False, "request_schema_declared": bool(args),
                    "schema_partial": False, "schema_contradictions": [], "declared_upper_bounds": [],
                }, f"{base}/types/{index}/fields/{i}", "GraphQL root field declaration")
        self.gaps.add("GraphQL introspection maps root fields. Resolver, nested field and query-budget enforcement need review.")
