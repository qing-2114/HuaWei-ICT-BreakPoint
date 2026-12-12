"""Project checked local reports for the bridge and the browser. No HTTP server or network."""
from copy import deepcopy

from agentarts.agents.policy import render_suggestion
from agentarts.contracts.validation import (
    _definitions, validate, validate_attack_response, validate_retest_response,
)
from agentarts.workflow.adapter import EST, RISK, SIM, VERIFY, VERSION
from agentarts.workflow.metrics_validator import NA, patched_order, validate_report

MAX_SAFE_INTEGER = 2**53 - 1
_UNKNOWN = {
    "stacking_policy": "优惠互斥条件待确认",
    "stacking_order": "优惠叠加顺序待确认",
    "refund_recalculation": "部分退货是否重算或扣回优惠待确认",
    "user_limit": "单用户参与次数待确认",
    "budget_cap": "活动条款中的预算上限待确认",
    "unknown": "未识别的条款需人工复核",
}


def _select(report, action):
    return deepcopy({key: report[key] for key in _definitions()[action + "_response"]["required"]})


def project(report, action):
    """Return a private orchestration snapshot or the calculation API's 422 body."""
    if action not in ("attack", "retest"):
        raise ValueError("未知 API 阶段")
    validate_report(report)
    if report["error"] and report["error"]["code"] == "INVALID_INPUT":
        failure = {"detail": deepcopy(report["error"])}
        validate("invalid_input_response", failure)
        return failure

    attack = _select(report, "attack")
    if report["rounds"]:
        # The split endpoint stops after the first proposed patch, before
        # learning whether a subsequent verification succeeded or failed.
        first = report["rounds"][0]["blue"]
        attack.update(status="completed", error=None, blue_patches=deepcopy(first["blue_patches"]),
                      investigation_suggestions=deepcopy(first["investigation_suggestions"]))
    if action == "attack":
        validate_attack_response(attack)
        return attack
    retest = _select(report, "retest")
    validate_retest_response(retest, attack=attack)
    return retest


def _nullable(value):
    return None if value == NA else value


def serialize_bps(value):
    """Preserve the exact signed integer even when JSON.parse would round it."""
    validate("reduction", value)
    if value == NA:
        return None
    return value if abs(value) <= MAX_SAFE_INTEGER else str(value)


def _finding(row, title, proof=None):
    # Severity is a display convention for this workflow's refund finding.
    return dict(plan_id=row["plan_id"], rule_id=row["rule_id"], title=title,
                severity="high" if proof else "medium", status="verified" if proof else "candidate",
                steps=row["steps"], precondition="；".join(row["preconditions"]), proof=proof)


def _proof(source, request, result):
    return dict(source=source, tool=SIM, tool_version=VERSION, input=request, output=result)


def _attack(data):
    confirmed = []
    for row in data["vulnerabilities"]:
        evidence = row["evidence"]
        proof = _proof(evidence["source"], evidence["request"], evidence["result"])
        confirmed.append(_finding(row, "部分退货未重算优惠，商家出现单笔亏损", proof))
    suggestions = [render_suggestion(tip) for tip in data["investigation_suggestions"]]
    missing = [_UNKNOWN[code] for code in data["missing_fields"]]
    assumptions = list(data["assumptions"])
    if data["brs_basis"] == "demo":
        assumptions.append("BRS 分项采用项目演示参数。")
    # The console renders unknowns in its rules panel. Keep candidates there
    # as well as in their own list, never mix their IDs into confirmed rows.
    parts = {"impact" if k == "scope" else k: _nullable(v) for k, v in data["brs_components"].items()}
    return dict(parsed_rules=data["parsed_rules"], assumptions=assumptions, unknowns=missing + suggestions,
                attack_plans=data["attack_plans"], blue_patches=data["blue_patches"],
                candidates=[_finding(p, "候选风险，尚无完整复现证据") for p in data["candidates"]],
                vulnerabilities=confirmed, investigation_suggestions=data["investigation_suggestions"],
                brs_basis=_nullable(data["brs_basis"]), brs_components_before=parts,
                message=data["error"]["message"] if data["error"] else "风险评估完成，补丁尚待复测。")


def _retest(data):
    verification = _nullable(data["verification"])
    last = data["rounds"][-1] if data["rounds"] else None
    remaining = None
    proof = None
    if verification:
        plan = data["attack_plans"][0]
        order = patched_order(plan, data["blue_patches"]) if last["patch_applied"] else plan[SIM]
        proof = _proof(data["source"], order, last["simulation"])
        remaining = []
        if data["remaining_vulnerabilities"]:
            title = "重算优惠后仍有单笔商家亏损" if last["patch_applied"] else "演练补丁未启用，原路径仍有亏损"
            remaining.append(_finding(plan, title, proof))
    summary = data["retest_summary"]
    if verification and verification["post_patch_loss_cents"]:
        summary += ("。模拟敞口按套利收益计算，单笔商家亏损仍为"
                    f" {verification['post_patch_loss_cents']} 分。")
    post = None
    if verification:
        post = dict(data["simulation_params"], loss_per_order_cents=last["simulation"]["exploit_gain_cents"])
    version = _nullable(data["patch_version"]) or data["rule_version"]
    result = dict(original_rule_version=data["rule_version"], rule_version=version,
                  retest_status=data["retest_status"], simulation_params=post,
                  retry_count=data["retry_count"], remaining_vulnerabilities=remaining,
                  verification=verification, proof=proof, retest_summary=summary,
                  blue_patches=data["blue_patches"], brs_components_after=None,
                  exposure_reduction_rate=_nullable(data["exposure_reduction_rate"]),
                  exposure_reduction_bps=serialize_bps(data["exposure_reduction_bps"]))
    if result["retest_status"] == "not_run":
        result["retest_status"] = "needs_review"
    for key in ("patch_effective", "post_patch_loss_cents", "normal_user_scenarios_total",
                "normal_user_scenarios_preserved", "ux_preservation_score", "ux_threshold"):
        result[key] = verification[key] if verification else None
    return result


def frontend(report, action):
    """Return only browser-facing fields. The internal snapshot and trace stay private."""
    data = project(report, action)
    if "detail" in data:
        return data
    attack = action == "attack"
    phase = "before" if attack else "after"
    result = {key: _nullable(data[key]) for key in (
        "scenario_id", "rule_version", "source", "status", "error", "random_seed",
        "business_params", "simulation_params", "disclaimer", "trace_ref",
        f"brs_score_{phase}", f"max_loss_{phase}_cents",
    )}
    result["tool_calls"] = [
        {"tool": event["node"], "status": event["status"]}
        for event in report["trace"]
        if event["node"] in (SIM, EST, VERIFY, RISK) and (event["round"] == 0) == attack
    ]
    curve = data[f"hourly_loss_curve_{phase}"]
    result[f"hourly_loss_curve_{phase}"] = None if curve == NA else [h["loss_cents"] for h in curve]
    result.update(_attack(data) if attack else _retest(data))
    return result


def http_response(report, action):
    """Suggested synchronous status/body pair for the bridge."""
    data = frontend(report, action)
    return (422 if "detail" in data else 200), data
