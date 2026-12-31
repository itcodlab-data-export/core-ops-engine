"""Turns a Pydantic model into a plain shape and lists the differences between two shapes.

A shape is "string", "number" or "boolean", or a dict with one key: object, list, map, enum or optional.
"""
from __future__ import annotations

from typing import Any, Collection, Mapping

from pydantic import BaseModel

Shape = Any


def shape_of(model: type[BaseModel]) -> Shape:
    schema = model.model_json_schema(mode="serialization")
    return _shape(schema, schema.get("$defs", {}))


def _shape(node: Mapping[str, Any], defs: Mapping[str, Any]) -> Shape:
    if "$ref" in node:
        return _shape(defs[node["$ref"].rsplit("/", 1)[1]], defs)
    if "anyOf" in node:
        real = [n for n in node["anyOf"] if n.get("type") != "null"]
        if len(real) != 1:
            raise ValueError("a union of two types has no shape")
        return {"optional": _shape(real[0], defs)}
    values = [node["const"]] if "const" in node else node.get("enum")
    if values is not None:
        return {"enum": sorted(values)} if all(isinstance(v, str) for v in values) else "number"
    kind = node["type"]
    if kind == "object" and "properties" in node:
        return {"object": {k: _shape(v, defs) for k, v in node["properties"].items()}}
    if kind == "object":
        return {"map": _shape(node["additionalProperties"], defs)}
    if kind == "array":
        return {"list": _shape(node["items"], defs)}
    return {"integer": "number"}.get(kind, kind)


def diff(ours: Shape, theirs: Shape, path: str, additions: Collection[str] = ()) -> list[str]:
    """Every difference in both directions. A field only we have is fine when `additions` declares its path."""
    if isinstance(ours, str) or isinstance(theirs, str):
        return [] if ours == theirs else [f"{path}: {_name(ours)} here, {_name(theirs)} there"]
    (kind, mine), = ours.items()
    (other, yours), = theirs.items()
    if kind != other:
        return [f"{path}: {kind} here, {other} there"]
    if kind == "enum":
        return [] if set(mine) == set(yours) else [f"{path}: different values {', '.join(sorted(set(mine) ^ set(yours)))}"]
    if kind != "object":
        return diff(mine, yours, path + ("[]" if kind == "list" else ".*" if kind == "map" else ""), additions)
    out = [f"{path}.{k}: only there" for k in sorted(set(yours) - set(mine))]
    out += [f"{path}.{k}: only here" for k in sorted(set(mine) - set(yours)) if f"{path}.{k}" not in additions]
    return out + [p for k in sorted(set(mine) & set(yours)) for p in diff(mine[k], yours[k], f"{path}.{k}", additions)]


def _name(shape: Shape) -> str:
    return shape if isinstance(shape, str) else next(iter(shape))
