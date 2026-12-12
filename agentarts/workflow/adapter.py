"""Strict in-process transport for the same four payloads as breakpoint-mcp."""
import math
import re
from concurrent.futures import Future, TimeoutError as WaitTimeout
from copy import deepcopy
from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from threading import Thread

from agentarts.contracts.validation import loads, validate
from agentarts.scripts.safety_scan import unsafe_trace
from agentarts.workflow.engine import (
    SIM, EST, VERIFY, RISK, VERSION, approved_scenarios, check_normal, local_transport, pairs,
)

BINDING = loads(Path(__file__).with_name("mcp_binding.json").read_text(encoding="utf-8"))
INVALID = "INVALID_MCP_RESPONSE"
SCORES = {
    "exposure": "financial_exposure_score",
    "exploitability": "exploitability_score",
    "scope": "impact_scope_score",
    "confidence": "evidence_confidence_score",
}


class ToolError(ValueError):
    """Only safe, predefined descriptions may reach reports."""

    def __init__(self, code):
        self.code = code
        self.message = BINDING["errors"][code]
        super().__init__(self.message)


def _require(ok, code="INVALID_INPUT"):
    if not ok:
        raise ToolError(code)


def _schema(name, data, code="INVALID_INPUT"):
    try:
        validate(name, data)
    except ValueError:
        raise ToolError(code) from None


def _request(name, request):
    _require(isinstance(name, str) and name in BINDING["tools"])
    _schema(BINDING["tools"][name]["input"], request)
    try:
        if name == VERIFY:
            before, after = request["attack_before"], request["attack_after"]
            _require(all(before[k] == after[k] for k in ("currency", "items", "refund_sku", "exploit_action")))
            _require(request["normal_user_scenarios"] == pairs(approved_scenarios()))
            _require(request.get("ux_threshold", 0.8) == 0.8)
    except (TypeError, ValueError):
        raise ToolError("INVALID_INPUT") from None
    return deepcopy(request)


def validate_order_amounts(request, result):
    """Shared order invariant, including future actions that do not return an item."""
    gross = sum(item["unit_price"] * item["quantity"] for item in request["items"])
    paid, refund = result["final_paid_cents"], result["refund_cents"]
    _require(0 <= paid <= gross and 0 <= refund <= gross, INVALID)
    _require(request["exploit_action"] == "partial_refund" or result["refund_cents"] == 0, INVALID)
    _require(result["merchant_net_cents"] == paid - refund, INVALID)
    _require(result["merchant_loss_cents"] == max(0, -result["merchant_profit_cents"]), INVALID)
    _require(result["exploit_gain_cents"] <= refund, INVALID)


@lru_cache(maxsize=8)
def _exposure_reference(items):
    # Only replay checks may share a reference. Real calls always run the engine.
    return local_transport(EST, dict(items))


def _check_exposure(request, result):
    parameters = dict(request, budget_cap_cents=request.get("budget_cap_cents"),
                      exploit_success_rate_assumption=1 / (request["exploit_difficulty"] + 1))
    _require(result["simulation_parameters"] == parameters, INVALID)
    fields = ("p50_loss_cents", "p95_loss_cents", "max_loss_cents")
    cap = request.get("budget_cap_cents", 10**15)
    previous = [0, 0, 0]
    curve = result["hourly_series"]
    hours = request["time_horizon_hours"]
    _require(len(curve) == hours, INVALID)
    base, remainder = divmod(request["expected_orders"], hours)
    for hour, point in enumerate(curve, 1):
        current = [point[k] for k in fields]
        cumulative_orders = base * hour + min(hour, remainder)
        _require(point["hour"] == hour and current == sorted(current), INVALID)
        _require(current[-1] <= min(cap, request["loss_per_order_cents"] * cumulative_orders), INVALID)
        _require(all(old <= new for old, new in zip(previous, current)), INVALID)
        previous = current
    _require(previous == [result[k] for k in fields], INVALID)
    _require(result == _exposure_reference(tuple(sorted(request.items()))), INVALID)


def _check_verification(request, result):
    total = result["normal_user_scenarios_total"]
    preserved = result["normal_user_scenarios_preserved"]
    ux = Decimal(str(result["ux_preservation_score"]))
    threshold = request.get("ux_threshold", 0.8)
    _require(total == len(request["normal_user_scenarios"]) and preserved <= total, INVALID)
    _require(ux * total == preserved and result["ux_threshold"] == threshold, INVALID)
    loss = result["post_patch_loss_cents"]
    after = request["attack_after"]
    _require(result["remaining_attack_paths"] == ([after["refund_sku"]] if loss else []), INVALID)
    before = local_transport(SIM, request["attack_before"])
    effective = before["merchant_loss_cents"] > 0 and loss == 0
    _require(result["patch_effective"] == effective, INVALID)
    _require(result["retest_passed"] == (effective and ux >= Decimal(str(threshold))), INVALID)
    _require(result["calculation_trace"] == [
        f"pre_patch_exploit_gain={before['exploit_gain_cents']} cents",
        f"post_patch_merchant_loss={loss} cents",
        f"normal_user_scenarios_preserved={preserved}/{total}",
    ], INVALID)
    # Only a lower UX score is permitted for negative test controls.
    # A residual amount must always agree with the actual order.
    reference = local_transport(VERIFY, request)
    _require(preserved <= reference["normal_user_scenarios_preserved"], INVALID)
    gross = sum(item["unit_price"] * item["quantity"] for item in after["items"])
    _require(reference["post_patch_loss_cents"] == loss <= gross, INVALID)
    if result["retest_passed"]:
        _require(result == reference, INVALID)


def _check_baseline(name, request, baseline):
    """Compare projections without adding workflow fields to the MCP payload."""
    if baseline is not None:
        _require(name in (VERIFY, EST))
        _request(EST, baseline)
        if name == EST:
            _require(request == dict(baseline, loss_per_order_cents=request["loss_per_order_cents"]), INVALID)


def validate_response(name, request, result, *, baseline=None):
    """Verify the original request as well as the output, including direct callers."""
    _request(name, request)
    _check_baseline(name, request, baseline)
    _schema(BINDING["tools"][name]["output"], result, INVALID)
    for line in result.get("calculation_trace", []) + result.get("assumptions", []):
        # Exact engine comparison below validates the numeric portion. Mask only
        # long cents literals here to avoid misidentifying them as personal IDs.
        _require(not unsafe_trace(re.sub(r"[0-9]+(?= cents$)", "#", line)), INVALID)
    if name == SIM:
        validate_order_amounts(request, result)
        expected = local_transport(SIM, request)
        if not result["valid"]:
            # An injected non-reproduction may withhold the gain. Reject any
            # unrelated amounts or free-form diagnostic even in an invalid row.
            expected["valid"] = False
            if result["exploit_gain_cents"] == 0:
                expected["exploit_gain_cents"] = 0
        _require(result == expected, INVALID)
    elif name == EST:
        _check_exposure(request, result)
    elif name == VERIFY:
        if baseline is not None and baseline["has_budget_cap"]:
            _require(result["post_patch_loss_cents"] <= baseline["budget_cap_cents"], INVALID)
        _check_verification(request, result)
    elif name == RISK:
        _require(result == local_transport(RISK, request), INVALID)
    return result


def _unwrap(name, value):
    # FastMCP's four functions return naked dicts. The trusted in-process
    # boundary records completion only after the call has returned normally.
    # An explicit bridge envelope must already attest the expected tool/version.
    if isinstance(value, dict) and "result" in value:
        envelope = value
    else:
        envelope = dict(tool=name, tool_version=VERSION, execution_status="completed", result=value)
    _require(set(envelope) == {"tool", "tool_version", "execution_status", "result"}, INVALID)
    _require(envelope["tool"] == name and envelope["execution_status"] == "completed", INVALID)
    _require(envelope["tool_version"] == BINDING["tool_version"] == VERSION, INVALID)
    return envelope["result"]


def simulate_request(plan):
    _schema("plan", plan)
    _require(isinstance(plan.get(SIM), dict) and plan["rule_id"] in plan["rule_ids"])
    request = _request(SIM, plan[SIM])
    _require({r["rule_id"] for r in request["promotion_rules"]} <= set(plan["rule_ids"]))
    return request


def exposure_request(plan, simulation_result):
    request = simulate_request(plan)
    validate_response(SIM, request, simulation_result)
    _require(simulation_result["valid"])
    scale = dict(plan[EST])
    del scale["loss_source"]
    scale["loss_per_order_cents"] = simulation_result["exploit_gain_cents"]
    return _request(EST, scale)


def verify_request(before, after, normal):
    try:
        check_normal(normal)
    except ValueError:
        raise ToolError("INVALID_INPUT") from None
    return _request(VERIFY, dict(attack_before=before, attack_after=after,
                                 normal_user_scenarios=pairs(normal), ux_threshold=0.8))


def risk_request(parts, before=None, after=None):
    _require(isinstance(parts, dict) and parts.keys() <= SCORES.keys())
    request = {SCORES[key]: value for key, value in parts.items() if value != "N/A"}
    if before is not None or after is not None:
        request.update(loss_before_cents=before, loss_after_cents=after)
    return _request(RISK, request)


def bounded_call(function, name, snapshot, timeout_seconds):
    """Bound waiting for a local function. Late results cannot modify report state."""
    result = Future()

    def invoke():
        try:
            result.set_result(function(name, deepcopy(snapshot)))
        except Exception as exc:
            result.set_exception(exc)

    try:
        Thread(target=invoke, daemon=True).start()
        return result.result(timeout=timeout_seconds)
    except WaitTimeout:
        raise TimeoutError from None


def call_tool(transport, name, request, *, timeout_seconds=BINDING["timeout_seconds"], baseline=None):
    """One attempt. Remote transports also need connection/read deadlines and cancellation."""
    snapshot = _request(name, request)
    _check_baseline(name, snapshot, baseline)
    _require(callable(transport), "MCP_NOT_CONNECTED")
    _require(type(timeout_seconds) in (int, float) and 0 < timeout_seconds <= 300
             and math.isfinite(timeout_seconds))
    try:
        raw = bounded_call(transport, name, snapshot, timeout_seconds)
    except (TimeoutError, WaitTimeout):
        raise ToolError("MCP_TIMEOUT") from None
    except PermissionError:
        raise ToolError("MCP_AUTH_ERROR") from None
    except ConnectionError:
        raise ToolError("MCP_NOT_CONNECTED") from None
    except Exception:
        raise ToolError("NODE_FAILED") from None
    try:
        decoded = loads(raw) if isinstance(raw, str) else raw
        result = validate_response(name, snapshot, _unwrap(name, decoded), baseline=baseline)
        if transport is local_transport and name == VERIFY:
            _require(result == local_transport(VERIFY, snapshot), INVALID)
        return deepcopy(result)
    except (ValueError, TypeError, KeyError):
        raise ToolError(INVALID) from None
