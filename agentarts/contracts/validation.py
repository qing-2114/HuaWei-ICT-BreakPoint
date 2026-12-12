"""Offline Draft 2020-12 subset used by breakpoint.schema.json.

Reject unsupported keywords and recursive refs. Wire integers are stricter than
JSON Schema's mathematical integers: even 1.0 is invalid for a cents field.
"""
import json
import math
from decimal import Decimal, DecimalException
import re
from functools import lru_cache
from pathlib import Path

DRAFT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA = Path(__file__).with_name("breakpoint.schema.json")
_TYPES = {"object": (dict,), "array": (list,), "string": (str,), "boolean": (bool,),
          "null": (type(None),), "number": (int, float), "integer": (int,)}
_SINGLE = {"items", "if", "then", "else", "not"}
_MANY = {"allOf", "anyOf", "oneOf"}
_LIMITS = {"minLength", "maxLength", "minItems", "maxItems"}
_KEYS = _SINGLE | _MANY | _LIMITS | {
    "$ref", "type", "description", "title", "minimum", "maximum", "pattern",
    "const", "enum", "properties", "additionalProperties", "required", "uniqueItems",
}


def _require(ok, path, reason):
    if not ok:
        raise ValueError(f"{path}: {reason}")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "$", f"duplicate JSON key {key}")
        result[key] = value
    return result


def _number(token):
    value = float(token)
    _require(math.isfinite(value), "$", "non-finite number")
    # The native engine requires float. Reject lossy literals before any threshold comparison.
    _require(Decimal(token) == Decimal(str(value)), "$", "lossy numeric literal")
    return value


def loads(text):
    """Decode exactly one JSON document, never extract JSON from Markdown."""
    _require(isinstance(text, str), "$", "expected JSON text")
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_float=_number, parse_constant=_number)
    except (RecursionError, DecimalException, ValueError) as exc:
        raise ValueError(f"$: invalid JSON ({exc})") from exc


def _identity(value, path="$"):
    """Check the JSON domain and compare structurally without conflating True and 1."""
    if type(value) is dict:
        _require(all(isinstance(k, str) for k in value), path, "non-string key")
        return dict, frozenset((k, _identity(v, f"{path}.{k}")) for k, v in value.items())
    if type(value) is list:
        return list, tuple(_identity(v, f"{path}[{i}]") for i, v in enumerate(value))
    if type(value) in (int, float):
        _require(type(value) is int or math.isfinite(value), path, "non-finite number")
        return "number", value
    _require(type(value) in (str, bool, type(None)), path, "not a JSON value")
    if isinstance(value, str):
        _require(not re.search(r"[\ud800-\udfff]", value), path, "unpaired surrogate")
    return type(value), value


def check_schema(schema):
    """Validate this project's supported dialect before using any definition."""
    _identity(schema)
    _require(isinstance(schema, dict) and schema.get("$schema") == DRAFT, "$", "wrong draft")
    defs = schema.get("$defs")
    _require(isinstance(defs, dict) and defs, "$.$defs", "expected named definitions")
    done, active = set(), set()

    def definition(name):
        if name in done:
            return
        _require(name not in active, f"$.$defs.{name}", "recursive reference")
        active.add(name)
        visit(defs[name], f"$.$defs.{name}")
        active.remove(name)
        done.add(name)

    def visit(node, path):
        _require(type(node) is dict, path, "expected schema object")
        for key, value in node.items():
            loc = f"{path}.{key}"
            _require(key in _KEYS, loc, "unsupported keyword")
            if key in _SINGLE:
                visit(value, loc)
            elif key in _MANY:
                _require(isinstance(value, list) and value, loc, "expected nonempty list")
                for i, child in enumerate(value):
                    visit(child, f"{loc}[{i}]")
            elif key == "properties":
                _require(isinstance(value, dict), loc, "expected properties object")
                for prop, child in value.items():
                    visit(child, f"{loc}.{prop}")
            elif key == "$ref":
                _require(isinstance(value, str) and value.startswith("#/$defs/")
                         and value[8:] in defs, loc, "unresolved local reference")
                definition(value[8:])
            elif key == "type":
                _require(isinstance(value, str) and value in _TYPES, loc, "unknown type")
            elif key in ("enum", "required"):
                _require(isinstance(value, list) and len(set(map(_identity, value))) == len(value),
                         loc, "expected distinct list")
                if key == "enum":
                    _require(value, loc, "empty enum")
                else:
                    _require(all(isinstance(v, str) for v in value), loc, "expected names")
            elif key in _LIMITS:
                _require(type(value) is int and value >= 0, loc, "expected nonnegative integer")
            elif key in ("minimum", "maximum"):
                _require(type(value) in (int, float), loc, "expected number")
            elif key in ("title", "description", "pattern"):
                _require(isinstance(value, str), loc, "expected string")
                if key == "pattern":
                    try:
                        re.compile(value)
                    except (re.error, OverflowError) as exc:
                        raise ValueError(f"{loc}: invalid pattern") from exc
            elif key == "additionalProperties":
                _require(value is False, loc, "only false supported")
            elif key == "uniqueItems":
                _require(type(value) is bool, loc, "expected boolean")
        _require("if" in node or not {"then", "else"}.intersection(node), path, "missing if")

    visit({k: v for k, v in schema.items() if k not in ("$schema", "$defs")}, "$")
    for name in defs:
        definition(name)


@lru_cache(maxsize=1)
def _definitions():
    schema = loads(SCHEMA.read_text(encoding="utf-8"))
    check_schema(schema)
    return schema["$defs"]


def _check(node, value, path, defs):
    def apply(other):
        _check(other, value, path, defs)

    def matches(other):
        try:
            apply(other)
            return True
        except ValueError:
            return False

    if "$ref" in node:
        apply(defs[node["$ref"][8:]])
    if "type" in node:
        _require(type(value) in _TYPES[node["type"]], path, f"expected {node['type']}")
    if "const" in node:
        _require(_identity(value) == _identity(node["const"]), path, "const mismatch")
    if "enum" in node:
        _require(_identity(value) in map(_identity, node["enum"]), path, "unknown enum")
    if isinstance(value, dict):
        props = node.get("properties", {})
        for key in node.get("required", []):
            _require(key in value, f"{path}.{key}", "required")
        for key, child in value.items():
            loc = f"{path}.{key}"
            if key in props:
                _check(props[key], child, loc, defs)
            else:
                _require(node.get("additionalProperties", True), loc, "unexpected field")
    elif isinstance(value, list):
        _require(node.get("minItems", 0) <= len(value) <= node.get("maxItems", math.inf),
                 path, "array length")
        if node.get("uniqueItems"):
            _require(len(set(map(_identity, value))) == len(value), path, "duplicate item")
        if "items" in node:
            for i, child in enumerate(value):
                _check(node["items"], child, f"{path}[{i}]", defs)
    elif isinstance(value, str):
        _require(node.get("minLength", 0) <= len(value) <= node.get("maxLength", math.inf),
                 path, "string length")
        if "pattern" in node:
            pattern = node["pattern"]
            # Unanchored text patterns deliberately require only one non-space character.
            match = re.fullmatch if pattern.startswith("^") and pattern.endswith("$") else re.search
            _require(match(pattern, value), path, "pattern mismatch")
    elif type(value) in (int, float):
        _require(node.get("minimum", -math.inf) <= value <= node.get("maximum", math.inf),
                 path, "number outside bounds")
    for other in node.get("allOf", []):
        apply(other)
    if "anyOf" in node:
        _require(any(map(matches, node["anyOf"])), path, "anyOf mismatch")
    if "oneOf" in node:
        _require(sum(map(matches, node["oneOf"])) == 1, path, "oneOf mismatch")
    if "not" in node:
        _require(not matches(node["not"]), path, "forbidden value")
    if "if" in node:
        apply(node.get("then" if matches(node["if"]) else "else", {}))


def validate_structure(name, value):
    """Validate a decoded value against a named definition or raise ValueError."""
    defs = _definitions()
    _require(isinstance(name, str) and name in defs, "$", "unknown schema definition")
    try:
        _identity(value)
        _check(defs[name], value, "$", defs)
    except RecursionError as exc:
        raise ValueError("$: excessive nesting") from exc


def validate_attack_response(value, *, expected_input=None):
    """Validate an orchestration response, optionally against the retained original request."""
    from agentarts.workflow.metrics_validator import reconcile
    validate_structure("attack_response", value)
    reconcile(value, expected_input=expected_input, retest=False)


def validate_retest_response(value, *, expected_input=None, attack=None):
    from agentarts.workflow.metrics_validator import reconcile
    validate_structure("retest_response", value)
    reconcile(value, expected_input=expected_input, retest=True)
    if attack is not None:
        validate_attack_response(attack, expected_input=expected_input)
        for field in _definitions()["attack_response"]["required"]:
            if field not in ("status", "error", "blue_patches"):
                _require(attack[field] == value[field], "$." + field, "attack snapshot changed")
        if value["rounds"]:
            _require(attack["status"] == "completed" and
                     attack["blue_patches"] == value["rounds"][0]["blue"]["blue_patches"],
                     "$.rounds", "patch not approved by attack snapshot")


def _checked_order(order):
    from agentarts.workflow.engine import promo
    from agentarts.scripts.safety_scan import sensitive
    promo._validate(order)
    # An SKU may be returned verbatim in a residual path, even on failure.
    identifiers = [row["sku"] for row in order["items"]] + [row["rule_id"] for row in order["promotion_rules"]]
    _require(not any(sensitive(v) for v in identifiers), "$", "unsafe SKU or promotion reference")


def validate(name, value):
    """The two orchestration API entry points always run semantic validation."""
    if name == "attack_response":
        return validate_attack_response(value)
    if name == "retest_response":
        return validate_retest_response(value)
    validate_structure(name, value)
    if name == "invalid_input_response":
        from agentarts.scripts.safety_scan import sensitive
        _require(not sensitive(value["detail"]["message"]), "$.detail.message", "unsafe error")
    if name == "normal_user_baseline":
        from agentarts.workflow.engine import check_normal
        check_normal(value["scenarios"])
    if name in ("estimate_financial_exposure_input", "main_case"):
        scale = value["exposure"] if name == "main_case" else value
        _require(scale["time_horizon_hours"] * scale["simulation_runs"] <= 5_000_000, "$", "too many samples")
        _require(scale["has_budget_cap"] or scale["loss_per_order_cents"] * scale["expected_orders"] <= 10**15,
                 "$", "uncapped exposure outside limits")
    if name in ("simulate_promo_exploit_input", "main_case", "normal_approved",
                "verify_rule_patch_input", "retest_case"):
        if name == "simulate_promo_exploit_input":
            _checked_order(value)
        elif name == "main_case":
            _checked_order(value["calculation"])
        elif name == "normal_approved":
            for phase in ("before", "after"):
                _checked_order(value[phase])
        else:
            body = value
            if name == "retest_case":
                _require(int(value["patched_rule_version"][1:]) > int(value["original_rule_version"][1:]),
                         "$.patched_rule_version", "version must advance")
                from agentarts.workflow.engine import approved_scenarios, pairs
                body = value["verification"]
                _require(body["normal_user_scenarios"] == pairs(approved_scenarios()) and
                         body.get("ux_threshold", 0.8) == 0.8, "$.verification", "unapproved UX baseline")
            before, after = body["attack_before"], body["attack_after"]
            _require(all(before[key] == after[key] for key in before if key != "refund_policy"),
                     "$.attack_after", "patch may only change the refund policy")
            if name == "retest_case":
                switch = "recalculate_or_claw_back_benefit"
                _require(not before["refund_policy"][switch] and after["refund_policy"][switch],
                         "$.verification.attack_after", "native retest requires a recalculation patch")
            for phase in ("attack_before", "attack_after"):
                _checked_order(body[phase])
            for row in body["normal_user_scenarios"]:
                _checked_order(row["before"])
                _checked_order(row["after"])
