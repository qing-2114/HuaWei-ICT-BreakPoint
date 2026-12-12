"""Validate a single role independently, including the tool evidence handed to it."""
from decimal import Decimal
import re

from agentarts.agents.parser.guard import uncapped_budget, validate_parse
from agentarts.agents.policy import plans_for, render_patch
from agentarts.contracts.validation import validate
from agentarts.knowledge.search import normalize_cards
from agentarts.scripts.safety_scan import sensitive
from agentarts.workflow.adapter import (
    EST, SIM, VERIFY, VERSION, approved_scenarios, exposure_request, validate_response, verify_request,
)
from agentarts.workflow.metrics_validator import brs, digest, reduction


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _unique(values, field):
    result = {v[field]: v for v in values}
    require(len(result) == len(values), "重复标识 " + field)
    return result


def _screen(value):
    if isinstance(value, dict):
        for key, field in value.items():
            # Schema-checked versions can contain 15 consecutive digits, which
            # look like personal data outside their structured field.
            if key in {"rule_version", "patch_version"}:
                validate("rule_version", field)
            elif key in {"request_digest", "result_digest", "exposure_request_digest", "exposure_digest"}:
                # A SHA-256 hex string may contain an accidental phone-like
                # substring. check_proof recomputes each digest from its data.
                validate("digest", field)
            elif key == "calculation_trace":
                # Tool traces are separately reconciled against the engine.
                _screen([re.sub(r"[0-9]+(?= cents$)", "#", line) for line in field])
            else:
                _screen(field)
    elif isinstance(value, list):
        for row in value:
            _screen(row)
    elif isinstance(value, str):
        require(not sensitive(value), "角色数据包含敏感信息")


def decision(retry_count, verification):
    validate("verify_rule_patch_output", verification)
    require(type(retry_count) is int and 0 <= retry_count <= 2, "轮次错误")
    vx = verification
    total, kept = vx["normal_user_scenarios_total"], vx["normal_user_scenarios_preserved"]
    require(kept <= total and Decimal(str(vx["ux_preservation_score"])) * total == kept,
            "UX 分数与样本计数不符")
    require(vx["ux_threshold"] == 0.8, "UX 阈值偏离核准基准")
    if retry_count == 2:
        return "needs_review", "MAX_RETRY_EXCEEDED"
    if kept * 5 < total * 4:
        return "needs_review", "UX_REGRESSION_FAILED"
    if (vx["patch_effective"] and vx["retest_passed"] and not vx["remaining_attack_paths"]
            and vx["post_patch_loss_cents"] == 0):
        return "passed", "OK"
    if retry_count == 0:
        return "retry", "RESIDUAL_RISK"
    return "needs_review", "MAX_RETRY_EXCEEDED"


def _check_promotion(rule, offer):
    text = rule["text"]
    require(rule["type"] == offer["type"], "优惠来源类型不符")
    if offer["type"] == "threshold_off":
        match = re.search(r"满(\d+)元?减(\d+)", text)
        require(match and offer["threshold"] == int(match[1]) * 100
                and offer["discount"] == int(match[2]) * 100, "满减原文与分值不符")
    elif offer["type"] == "member_rate":
        match = re.search(r"会员(\d+(?:\.\d+)?)折", text)
        require(match, "会员支付比例未定义")
        price = Decimal(match[1])
        require(offer["rate_bps"] == price * (100 if price > 10 else 1000), "会员基点不符")
    else:
        require("直播券" in text and offer["amount"] == 4000 and offer["stackable"],
                "直播券面额或叠加假设漂移")


def check_plans(payload, plans):
    """Derive coverage from the supplied text and audit units independently of the renderer."""
    rules = _unique(payload["parser"]["parsed_rules"], "rule_id")
    request = payload["request"]
    expected = _unique(plans_for(payload), "plan_id")
    require(_unique(plans, "plan_id").keys() == expected.keys(), "缺少适用策略或存在额外路径")
    for plan in plans:
        spec = expected[plan["plan_id"]]
        refs = set(plan["rule_ids"])
        require(plan["rule_id"] in refs and refs <= rules.keys(), "路径引用错误")
        # The reviewed operation determines its steps and assumptions. They are
        # not a free-text channel for claims about a calculation or a verdict.
        for key in ("rule_ids", "rule_id", "strategy", "steps", "preconditions", "missing_evidence_code"):
            require(plan[key] == spec[key], "策略、计划引用或前提偏离规则")
        scale = plan[EST]
        if scale["has_budget_cap"]:
            require(scale.get("budget_cap_cents") == request["business_params"]["budget_cap_cents"],
                    "启用预算时须保留原始上限")
        else:
            require("budget_cap_cents" not in scale and uncapped_budget(payload["parser"]["parsed_rules"]),
                    "关闭预算需要明确且一致的无上限条款")
        require(scale["random_seed"] == request["random_seed"]
                and scale["expected_orders"] == request["business_params"]["expected_orders"]
                and scale["exploit_difficulty"] == 3 and scale["simulation_runs"] == 5000
                and scale["time_horizon_hours"] == 24 and scale == spec[EST], "模拟参数被替换")
        sim = plan[SIM]
        if spec[SIM] is None:
            require(sim is None, "缺少状态的策略不可执行")
            continue
        require(sim is not None and sim["exploit_action"] == "partial_refund", "路径和工具不符")
        items = _unique(sim["items"], "sku")
        require(sim["refund_sku"] == "filler" and set(items) == {"main", "filler"}
                and sim["items"] == spec[SIM]["items"], "订单参数或退款商品错误")
        _unique(sim["promotion_rules"], "rule_id")
        for offer in sim["promotion_rules"]:
            require(offer["rule_id"] in refs, "优惠未绑定原规则")
            _check_promotion(rules[offer["rule_id"]], offer)
        require(sim["promotion_rules"] == spec[SIM]["promotion_rules"], "优惠缺失或顺序错误")
        require(sim["refund_policy"] == spec[SIM]["refund_policy"], "优惠重算与声明不符")


def check_proof(proof, *, plan=None, source=None):
    """Bind the independent SIM and EST snapshots to this finding, not just to a shape."""
    validate("proof", proof)
    require(proof["execution_status"] == "completed" and proof["tool_version"] == VERSION,
            "工具执行状态或版本错误")
    require(source is None or proof["source"] == source, "证据来源漂移")
    for key in ("request", "result", "exposure_request", "exposure"):
        require(digest(proof[key]) == proof[key + "_digest"], "工具请求或结果摘要不符")
    sim, result = proof["request"], proof["result"]
    est = proof["exposure_request"]
    require(result["valid"] and result["exploit_gain_cents"] > 0 and result["merchant_loss_cents"] > 0,
            "工具未复现该风险")
    require(est["loss_per_order_cents"] == result["exploit_gain_cents"], "单笔敞口口径不符")
    if plan is not None:
        require(plan["strategy"] == "partial_refund" and plan["missing_evidence_code"] == "READY"
                and proof["plan_id"] == plan["plan_id"] and proof["rule_id"] == plan["rule_id"]
                and plan[SIM] == sim and exposure_request(plan, result) == est, "证据与原路径不符")
    else:
        validate_response(SIM, sim, result)
    validate_response(EST, est, proof["exposure"])


def adjudicate(plans, proofs, parts):
    """Reconstruct a partition from independently validated evidence and known plan IDs."""
    by_id = _unique(plans, "plan_id")
    good, conflicts = {}, []
    for proof in proofs:
        pid = proof["plan_id"]
        require(pid in by_id, "证据目标未知")
        check_proof(proof, plan=by_id[pid])
        if pid in good and proof != good[pid] and pid not in conflicts:
            conflicts.append(pid)
        good[pid] = proof
    pending, verified = [], []
    for pid, plan in by_id.items():
        if pid in conflicts or pid not in good:
            pending.append(plan)
            continue
        finding = {k: plan[k] for k in ("plan_id", "rule_id", "preconditions", "steps")}
        verified.append(dict(finding, status="verified", evidence=good[pid]))
    score = brs(parts) if verified and not (pending or conflicts) else "N/A"
    return dict(vulnerabilities=verified, candidates=pending, conflicts=conflicts,
                brs_components=parts, brs_score_before=score)


def _check_patch(patch, finding, rules, operation):
    rid = finding["rule_id"]
    require(rid in rules and rules[rid]["type"] == "refund"
            and patch["target_rule_id"] == rid and patch["plan_id"] == finding["plan_id"]
            and patch["operation"] == operation, "补丁范围或操作错误")
    rendered = render_patch(rules[rid]["text"], operation)
    require(all(patch[key] == value for key, value in rendered.items()), "补丁与允许的操作不符")


def _check_blue(payload, output, rules):
    candidates = _unique(payload["candidates"], "plan_id")
    targets = _unique(payload["vulnerabilities"], "plan_id")
    require(not candidates.keys() & targets.keys(), "候选与已验证路径重叠")
    for pid, finding in targets.items():
        proof = finding["evidence"]
        require(pid == proof["plan_id"] and finding["rule_id"] == proof["rule_id"]
                and finding["rule_id"] in rules and rules[finding["rule_id"]]["type"] == "refund",
                "证据目标错误")
        check_proof(proof)
        for offer in proof["request"]["promotion_rules"]:
            require(offer["rule_id"] in rules, "证据引用未知优惠")
            _check_promotion(rules[offer["rule_id"]], offer)
    tips = _unique(output["investigation_suggestions"], "plan_id")
    require(tips.keys() == candidates.keys(), "调查建议必须逐一对应候选计划")
    for pid, plan in candidates.items():
        code = plan["missing_evidence_code"]
        require(plan["rule_id"] in rules and tips[pid]["rule_id"] == plan["rule_id"]
                and tips[pid]["missing_evidence_code"] == ("NOT_REPRODUCED" if code == "READY" else code),
                "调查对象或缺证原因不一致")
    patches = _unique(output["blue_patches"], "plan_id")
    if payload["retry_count"] >= 2:
        require(not patches, "禁止第三轮补丁")
        return
    require(patches.keys() == targets.keys(), "补丁未覆盖已验证的漏洞")
    previous = _unique(payload["previous_patches"], "plan_id")
    remaining = set(payload["remaining_attack_paths"])
    if payload["retry_count"] == 1:
        require(previous.keys() == targets.keys() and remaining and remaining <= targets.keys(),
                "缺少前轮补丁或目标未对应残留路径")
        for pid, patch in previous.items():
            _check_patch(patch, targets[pid], rules, "recalculate_refund")
    else:
        require(not previous and not remaining, "首轮不应有前次补丁或残留路径")
    for pid, patch in patches.items():
        op = "reconcile_cumulative_refund" if pid in remaining else "recalculate_refund"
        _check_patch(patch, targets[pid], rules, op)


def _check_retest(payload, output, inactive_patch):
    vx = payload["verification"]
    after = payload["attack_after"]
    # The only supported edit is switching the original refund policy on.
    require(after["refund_policy"]["recalculate_or_claw_back_benefit"] is (not inactive_patch),
            "实际退款重算开关不符")
    if inactive_patch:
        require(not vx["retest_passed"] and vx["remaining_attack_paths"], "未生效补丁不可通过")
    before = dict(after, refund_policy={"recalculate_or_claw_back_benefit": False})
    validate_response(VERIFY, verify_request(before, after, approved_scenarios()), vx)
    sku = after["refund_sku"]
    require(vx["remaining_attack_paths"] == ([sku] if vx["post_patch_loss_cents"] else []),
            "残留路径未绑定复测商品")
    require(int(payload["patch_version"][1:]) == int(payload["rule_version"][1:]) + payload["retry_count"] + 1,
            "复测版本不符")
    require((output["decision"], output["reason"]) == decision(payload["retry_count"], vx), "复测结论不符")
    require(output["exposure_reduction_bps"] == reduction(
        payload["max_loss_before_cents"], payload["max_loss_after_cents"]), "收敛率不符")


def check_role(role, payload, output, *, inactive_patch=False):
    """Strict JSON Schema plus independent checks on IDs, authority and business semantics."""
    validate(role + "_input", payload)
    validate(role + "_output", output)
    _screen(payload)
    _screen(output)
    if "knowledge" in payload:
        kb = {"parser": "B", "red": "A", "judge": "B", "blue": "C"}[role]
        require(payload["knowledge"] == normalize_cards(kb, payload["knowledge"]),
                "角色知识卡重复、串库或与审核记录不符")
    for k in ("scenario_id", "rule_version"):
        require(output[k] == payload[k], "场景或版本漂移")
        if "parser" in payload:
            require(payload["parser"][k] == payload[k], "解析上下文漂移")
    rules = _unique(payload.get("parser", {}).get("parsed_rules", []), "rule_id")
    if role == "parser":
        validate_parse(payload["request"]["raw_rule_text"], output)
    elif role == "red":
        check_plans(payload, output["attack_plans"])
    elif role == "judge":
        check_plans(payload, payload["attack_plans"])
        require(all(p["source"] == payload["source"] for p in payload["mcp_proofs"]), "工具来源不符")
        expected = adjudicate(payload["attack_plans"], payload["mcp_proofs"], payload["brs_components"])
        require(all(output[k] == v for k, v in expected.items()), "证据、裁决或 BRS 与独立输入不符")
    elif role == "blue":
        _check_blue(payload, output, rules)
    elif role == "retest":
        _check_retest(payload, output, inactive_patch)
    else:
        raise ValueError("未知角色")
