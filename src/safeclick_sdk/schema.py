"""
The result-schema subset (standard library only): what an extension's adapter may return, declared in its manifest.

A deliberately small subset of JSON Schema, closed by default:
  * `type`: one of object, array, string, integer, number, boolean, null (required on every node);
  * object: `properties` (name -> schema), `required` (names that are in `properties`), `additionalProperties`
    (only `false`, the default: unknown keys are refused);
  * array: `items` (one schema, required), `maxItems` (≤ 500; default 100);
  * string: `maxLength` (≤ 4096; default 255), `enum` (≤ 50 strings);
  * integer / number: `minimum`, `maximum`.
The root is an object. At most 8 levels deep and 200 schema nodes. Anything else in a schema is an error, so a manifest
can't declare a shape SafeClick doesn't check. SafeClick validates every adapter result against it before parsing,
then applies its own sanitising.
"""

from __future__ import annotations

import math

TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})
_ALLOWED = {
    "object": {"type", "properties", "required", "additionalProperties"},
    "array": {"type", "items", "maxItems"},
    "string": {"type", "maxLength", "enum"},
    "integer": {"type", "minimum", "maximum"},
    "number": {"type", "minimum", "maximum"},
    "boolean": {"type"},
    "null": {"type"},
}
MAX_DEPTH = 8
MAX_NODES = 200
DEFAULT_MAX_LENGTH, MAX_MAX_LENGTH = 255, 4096
DEFAULT_MAX_ITEMS, MAX_MAX_ITEMS = 100, 500
MAX_ENUM = 50
MAX_PROPERTY_NAME = 64


class SchemaError(ValueError):
    """A result schema is outside the supported subset. `path` locates the problem inside the schema."""

    def __init__(self, path: str, message: str):
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def validate_schema(schema, path: str = "result_schema") -> None:
    """Raise SchemaError (with a path) unless `schema` is a valid root schema of the subset."""
    counter = [0]
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise SchemaError(path, "the root must be an object schema")
    _node(schema, path, 1, counter)


def _node(schema, path: str, depth: int, counter: list[int]) -> None:
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise SchemaError(path, f"more than {MAX_NODES} schema nodes")
    if depth > MAX_DEPTH:
        raise SchemaError(path, f"nested deeper than {MAX_DEPTH} levels")
    if not isinstance(schema, dict):
        raise SchemaError(path, "a schema is an object")
    kind = schema.get("type")
    if kind not in TYPES:
        raise SchemaError(f"{path}.type", f"one of {sorted(TYPES)}")
    unknown = set(schema) - _ALLOWED[kind]
    if unknown:
        raise SchemaError(path, f"unsupported keyword(s) for type {kind}: {sorted(unknown)}")
    if kind == "object":
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            raise SchemaError(f"{path}.properties", "an object of property schemas")
        for name, child in properties.items():
            if not isinstance(name, str) or not 1 <= len(name) <= MAX_PROPERTY_NAME:
                raise SchemaError(f"{path}.properties", f"property names are 1-{MAX_PROPERTY_NAME} characters")
            _node(child, f"{path}.properties.{name}", depth + 1, counter)
        required = schema.get("required", [])
        if not isinstance(required, list) or len(set(required)) != len(required) or not all(r in properties for r in required):
            raise SchemaError(f"{path}.required", "a list of distinct names declared in properties")
        if schema.get("additionalProperties", False) is not False:
            raise SchemaError(f"{path}.additionalProperties", "only false is supported (unknown keys are refused)")
    elif kind == "array":
        if "items" not in schema:
            raise SchemaError(f"{path}.items", "required for an array")
        max_items = schema.get("maxItems", DEFAULT_MAX_ITEMS)
        if type(max_items) is not int or not 0 <= max_items <= MAX_MAX_ITEMS:
            raise SchemaError(f"{path}.maxItems", f"an integer from 0 to {MAX_MAX_ITEMS}")
        _node(schema["items"], f"{path}.items", depth + 1, counter)
    elif kind == "string":
        max_length = schema.get("maxLength", DEFAULT_MAX_LENGTH)
        if type(max_length) is not int or not 0 <= max_length <= MAX_MAX_LENGTH:
            raise SchemaError(f"{path}.maxLength", f"an integer from 0 to {MAX_MAX_LENGTH}")
        if "enum" in schema:
            enum = schema["enum"]
            if not isinstance(enum, list) or not 1 <= len(enum) <= MAX_ENUM or not all(isinstance(v, str) for v in enum):
                raise SchemaError(f"{path}.enum", f"1-{MAX_ENUM} strings")
            if len(set(enum)) != len(enum) or any(len(v) > max_length for v in enum):
                raise SchemaError(f"{path}.enum", "distinct strings within maxLength")
    elif kind in ("integer", "number"):
        for bound in ("minimum", "maximum"):
            if bound in schema and not (_number(schema[bound]) and (kind == "number" or type(schema[bound]) is int)):
                raise SchemaError(f"{path}.{bound}", f"a finite {kind}")
        if "minimum" in schema and "maximum" in schema and schema["minimum"] > schema["maximum"]:
            raise SchemaError(path, "minimum is above maximum")


def validate_value(schema: dict, value, path: str = "result") -> list[str]:
    """Every way `value` breaks `schema` (a schema that passed validate_schema), as `path: problem` strings."""
    errors: list[str] = []
    _value(schema, value, path, errors)
    return errors


def _value(schema: dict, value, path: str, errors: list[str]) -> None:
    kind = schema["type"]
    if kind == "object":
        if not isinstance(value, dict):
            errors.append(f"{path}: expected an object")
            return
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                errors.append(f"{path}.{name}: required")
        for name, child in value.items():
            if name not in properties:
                errors.append(f"{path}: unexpected key {str(name)[:64]!r}")
            else:
                _value(properties[name], child, f"{path}.{name}", errors)
    elif kind == "array":
        if not isinstance(value, list):
            errors.append(f"{path}: expected an array")
            return
        if len(value) > schema.get("maxItems", DEFAULT_MAX_ITEMS):
            errors.append(f"{path}: more than {schema.get('maxItems', DEFAULT_MAX_ITEMS)} items")
            return
        for index, item in enumerate(value):
            _value(schema["items"], item, f"{path}[{index}]", errors)
    elif kind == "string":
        if not isinstance(value, str):
            errors.append(f"{path}: expected a string")
        elif len(value) > schema.get("maxLength", DEFAULT_MAX_LENGTH):
            errors.append(f"{path}: longer than {schema.get('maxLength', DEFAULT_MAX_LENGTH)} characters")
        elif "enum" in schema and value not in schema["enum"]:
            errors.append(f"{path}: not one of the allowed values")
    elif kind == "integer":
        if type(value) is not int:
            errors.append(f"{path}: expected an integer")
        else:
            _bounds(schema, value, path, errors)
    elif kind == "number":
        if not _number(value):
            errors.append(f"{path}: expected a finite number")
        else:
            _bounds(schema, value, path, errors)
    elif kind == "boolean":
        if not isinstance(value, bool):
            errors.append(f"{path}: expected true or false")
    elif value is not None:
        errors.append(f"{path}: expected null")


def _bounds(schema: dict, value, path: str, errors: list[str]) -> None:
    if "minimum" in schema and value < schema["minimum"]:
        errors.append(f"{path}: below {schema['minimum']}")
    if "maximum" in schema and value > schema["maximum"]:
        errors.append(f"{path}: above {schema['maximum']}")
