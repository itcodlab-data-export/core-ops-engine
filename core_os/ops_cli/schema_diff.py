"""Compares what the dashboard reads with what the API declares (OpenAPI). Returns every difference found."""
from __future__ import annotations

from typing import Any, Mapping

Schema = Mapping[str, Any]


def resolve(schema: Schema, doc: Schema) -> Schema:
    while "$ref" in schema:
        node: Any = doc
        for part in schema["$ref"].removeprefix("#/").split("/"):
            node = node[part]
        schema = node
    return schema


def split_null(schema: Schema, doc: Schema) -> tuple[Schema, bool]:
    """(schema without null, may it be null?)"""
    schema = resolve(schema, doc)
    options = [resolve(s, doc) for s in schema.get("anyOf", ())]
    real = [s for s in options if s.get("type") != "null"]
    if options and len(real) == 1:
        inner, nullable = split_null(real[0], doc)
        return inner, nullable or len(real) < len(options)
    return schema, schema.get("type") == "null"


def allowed(schema: Schema, doc: Schema) -> list[Any] | None:
    """The closed set of values, or None when the API may answer with anything of the type."""
    if "const" in schema:
        return [schema["const"]]
    if "enum" in schema:
        return list(schema["enum"])
    if "anyOf" in schema:
        parts = [allowed(resolve(s, doc), doc) for s in schema["anyOf"]]
        return None if any(p is None for p in parts) else [v for p in parts for v in p]
    return None


def compare(want: Any, got: Schema, doc: Schema, path: str) -> list[str]:
    optional = isinstance(want, dict) and "optional" in want
    want = want["optional"] if optional else want
    schema, nullable = split_null(got, doc)
    out = [] if optional or not nullable else [f"{path}: API may send null, dashboard refuses it"]
    if isinstance(want, str):
        return out + _scalar(want, schema, doc, path)
    (kind, inner), = want.items()
    if kind == "enum":
        values = allowed(schema, doc)
        if values is None:
            return out + [f"{path}: API may send any text, dashboard expects a fixed list"]
        extra = sorted(str(v) for v in values if v not in inner)
        return out + ([f"{path}: dashboard refuses {', '.join(extra)}"] if extra else [])
    if kind == "object":
        if "properties" not in schema:
            return out + [f"{path}: API does not send an object with fixed fields"]
        for name, shape in inner.items():
            at = f"{path}.{name}"
            field = schema["properties"].get(name)
            out += [f"{at}: missing in the API"] if field is None else compare(shape, field, doc, at)
        return out
    if kind == "list":
        if schema.get("type") != "array":
            return out + [f"{path}: API does not send a list"]
        items = schema.get("prefixItems") or [schema.get("items", {})]
        return out + sorted({p for s in items for p in compare(inner, s, doc, f"{path}[]")})
    extra_props = schema.get("additionalProperties")
    if schema.get("type") != "object" or not isinstance(extra_props, dict):
        return out + [f"{path}: API does not send a map"]
    return out + compare(inner, extra_props, doc, f"{path}.*")


def _scalar(want: str, schema: Schema, doc: Schema, path: str) -> list[str]:
    if want == "true":
        return [] if allowed(schema, doc) == [True] else [f"{path}: API may send something other than true"]
    values = allowed(schema, doc)
    kinds = {"string": (str,), "number": (int, float), "boolean": (bool,)}[want]
    if values is not None:
        ok = all(isinstance(v, kinds) and (want == "boolean" or not isinstance(v, bool)) for v in values)
    else:
        ok = schema.get("type") in {"string": ("string",), "number": ("number", "integer"), "boolean": ("boolean",)}[want]
    return [] if ok else [f"{path}: API does not send a {want}"]


def check_body(sample: Mapping[str, Any], schema: Schema, doc: Schema, path: str) -> list[str]:
    """Would the API accept the exact fields and fixed values that the dashboard sends?"""
    schema = resolve(schema, doc)
    known = schema.get("properties", {})
    out = [f"{path}: API does not know {k}" for k in sorted(set(sample) - set(known))]
    out += [f"{path}: API also needs {k}" for k in sorted(set(schema.get("required", ())) - set(sample))]
    for key in sorted(set(sample) & set(known)):
        values = allowed(split_null(known[key], doc)[0], doc)
        if values is not None and sample[key] not in values:
            out.append(f"{path}: API refuses this value of {key}")
    return out
