import re
from copy import deepcopy
from pathlib import Path

from agentarts.agents.parser.guard import (
    USER_LIMIT,
    exclusive_offers,
    parse_fixture,
    permits_refund,
    refund_recalculation,
    uncapped_budget,
    validate_parse,
)
from agentarts.contracts.validation import loads, validate
from agentarts.workflow.adapter import EST, SIM
from agentarts.workflow.metrics_validator import brs, reduction

_MAIN = Path(__file__).resolve().parents[2] / "examples" / "main_case.json"
_RECALC = "recalculate_or_claw_back_benefit"
_OFFER = {
    "threshold_off": r"(?:全场)?满300(?:元)?减50(?:元)?(?:，核验舍入边界、零元与负收益)?",
    "member_rate": r"会员(?:88|8\.8)折",
    "coupon": r"(?:可叠加|使用|可用|领取|发放)?直播券",
}


def _offers(rules, case):
    selected = {}
    for rule in rules:
        kind = rule["type"]
        if kind not in _OFFER:
            continue
        if kind in selected or not re.fullmatch(_OFFER[kind], rule["text"].rstrip("。")):
            return []
        selected[kind] = rule["rule_id"]
    return [
        dict(offer, rule_id=selected[offer["type"]])
        for offer in case["calculation"]["promotion_rules"]
        if offer["type"] in selected
    ]


def _scale(request, case, rules):
    params = request["business_params"]
    scale = dict(
        case["exposure"],
        expected_orders=params["expected_orders"],
        random_seed=request["random_seed"],
        loss_source="exploit_gain_cents",
    )
    del scale["loss_per_order_cents"]
    if uncapped_budget(rules):
        scale["has_budget_cap"] = False
        del scale["budget_cap_cents"]
    else:
        scale["budget_cap_cents"] = params["budget_cap_cents"]
    return scale


def _basket(params, case, total=None):
    main, filler = deepcopy(case["calculation"]["items"])
    if total is not None:
        filler.update(unit_price=1, cost=0)
    price = params["average_order_value_cents"] if total is None else total - 1
    main.update(unit_price=price, cost=(price * params["cost_ratio_bps"] + 5000) // 10000)
    return [main, filler]


def plans_for(payload):
    parser, request = payload["parser"], payload["request"]
    raw = request["raw_rule_text"]
    validate_parse(raw, parser)
    rules = parser["parsed_rules"]
    case = loads(_MAIN.read_text(encoding="utf-8"))
    offers = _offers(rules, case)
    if not offers:
        return []
    ids = {p["rule_id"] for p in offers}
    params = request["business_params"]
    plans = []

    def add(label, strategy, rid, premise, steps, code="READY", *, recalc=True, total=None):
        sim = None
        conditions = [premise]
        if code == "READY":
            items = _basket(params, case, total)
            if not all(item["unit_price"] for item in items):
                code = "ZERO_PRICE"
            else:
                sim = {
                    "currency": "CNY",
                    "items": items,
                    "promotion_rules": deepcopy(offers),
                    "exploit_action": "partial_refund",
                    "refund_sku": "filler",
                    "refund_policy": {_RECALC: recalc},
                }
                conditions.append("合成订单，先满减后会员折扣再用券，仅计算原文涉及的优惠")
                if any(offer["type"] == "coupon" for offer in offers):
                    conditions.append("演示假设直播券面额4000分且可叠加")
                if strategy != "partial_refund":
                    conditions.append("只核对计价轨迹，模拟退回凑单商品并重算优惠作为对照")
        plans.append(
            dict(
                plan_id=label,
                strategy=strategy,
                rule_id=rid,
                rule_ids=[r["rule_id"] for r in rules if r["rule_id"] in ids | {rid}],
                preconditions=conditions,
                steps=steps,
                status="unverified",
                missing_evidence_code=code,
                **{SIM: sim, EST: _scale(request, case, rules)},
            )
        )

    limit = next((r for r in rules if USER_LIMIT.search(r["text"])), None)
    budget = next((r for r in rules if r["type"] == "budget"), None)
    usage = next(
        (
            r
            for r in rules
            if "预算" in r["text"]
            and re.search(
                r"耗尽|用完|已用|已使用|已消耗|已花|已支出|剩余|仅剩|还剩|余额|已占用|预占|占额|冻结",
                r["text"],
            )
        ),
        None,
    )
    refund_clauses = [r for r in rules if r["type"] == "refund"]
    order_clauses = [r["text"].rstrip("。") for r in rules if re.search("先.+(?:后|再)", r["text"])]
    standard_order = (
        r"(?:均可叠加[，,])?先满减(?:后|再)(?:会员)?(?:折扣|折)(?:再(?:用)?(?:直播)?券)?"
    )
    unsupported_order = len(offers) > 1 and (
        exclusive_offers(raw)
        or "不可与" in raw
        or any(not re.fullmatch(standard_order, s) for s in order_clauses)
    )
    if limit:
        add(
            "user_limit",
            "limit",
            limit["rule_id"],
            "仅核验原文限次，缺少单用户历史使用状态",
            ["对照首次使用与同一用户再次申请", "核对历史已用次数与活动限额"],
            "USER_HISTORY",
        )
    if usage:
        add(
            "budget_usage",
            "budget",
            usage["rule_id"],
            "缺少活动预算实时消耗记录",
            ["对照占用前后可用额度", "核对预算耗尽后的优惠申请"],
            "BUDGET_USAGE",
        )
    if refund_clauses:
        text = "；".join(r["text"] for r in refund_clauses)
        refund = next((r for r in refund_clauses if re.search("部分退[货款回]", r["text"])), None)
        recalc = refund_recalculation(text)
        code = "READY"
        if not refund or not permits_refund(refund_clauses):
            code = "UNSUPPORTED_ACTION"
        elif unsupported_order:
            code = "UNSUPPORTED_ORDER"
        elif any(r["type"] == "other" for r in rules):
            code = "UNSUPPORTED_ACTION"
        premise = "仅核验原文已声明的退货重算" if recalc else "仅核验原文明示的不重算退款"
        if recalc is None:
            premise = "原文未明确重算规则，按不扣回优惠的演示假设测试"
        if code != "READY":
            premise = "原文的退货操作或优惠顺序不在工具支持范围内"
        ids.update(r["rule_id"] for r in refund_clauses)
        add(
            "refund",
            "partial_refund",
            (refund or refund_clauses[0])["rule_id"],
            premise,
            ["按规则顺序计算合成订单", "退回凑单商品，对照重算与不重算的退款及净额"],
            code,
            recalc=recalc is True,
        )
    elif unsupported_order:
        add(
            "reverse_order",
            "stacking",
            offers[1]["rule_id"],
            "原文指定了工具未支持的优惠顺序或互斥条件",
            ["核实规则中的顺序或互斥约定", "补充相同购物篮的对照计价证据"],
            "UNSUPPORTED_ORDER",
        )
    elif len(offers) > 1:
        target = offers[1]["rule_id"]
        add(
            "fixed_order",
            "stacking",
            target,
            "按工具支持的叠加顺序核对优惠",
            ["按原价核对门槛", "检查各项优惠的先后顺序及舍入"],
        )
        add(
            "reverse_order",
            "stacking",
            target,
            "需要不同的优惠执行顺序",
            ["调换前两项优惠顺序", "对比相同购物篮的门槛与支付轨迹"],
            "UNSUPPORTED_ORDER",
        )
    elif offers[0]["type"] == "threshold_off" and re.search("边界|临界", raw):
        for total in (0, 29999, 30000):
            add(
                "boundary_" + str(total),
                "boundary",
                offers[0]["rule_id"],
                f"合成订单原价合计{total}分",
                ["核对订单原价与门槛", "检查临界金额的优惠及舍入"],
                "READY" if total else "ZERO_PRICE",
                total=total,
            )
    elif not plans:
        offer = offers[0]
        if offer["type"] == "coupon":
            if budget:
                add(
                    "budget_usage",
                    "budget",
                    budget["rule_id"],
                    "核实活动预算口径与实际占额",
                    ["核对活动预算规则", "对照实际用量与预算熔断状态"],
                    "BUDGET_USAGE",
                )
            else:
                add(
                    "repeat",
                    "limit",
                    offer["rule_id"],
                    "缺少单用户历史用券次数",
                    ["对照首次领券与重复领券", "核对单用户限次状态"],
                    "USER_HISTORY",
                )
        else:
            name = "threshold" if offer["type"] == "threshold_off" else "member_boundary"
            add(
                name,
                "boundary",
                offer["rule_id"],
                "仅核对优惠计价与舍入",
                ["创建合成购物篮", "核对单项优惠的计算轨迹"],
            )
    return plans


_REASONS = {
    "STOCK_STATE": "核实库存及预占、释放记录",
    "ORDER_STATE": "补充优惠顺序",
    "EXCLUSIVE_STATE": "补充互斥组状态",
    "GIFT_STATE": "核实赠品发放和退回状态",
    "ELIGIBILITY_STATE": "核实参与资格和适用范围",
    "MISSING_RETURNS": "核实分批退货记录",
    "MISSING_ORDER": "补充优惠顺序",
    "MISSING_EXCLUSIVE": "补充互斥组状态",
    "MISSING_BOUNDARY": "补充边界策略",
    "UNCERTAIN_RULE": "明确条款适用条件",
    "MISSING_OFFERS": "补充参与对照的优惠",
    "LIMIT_MISMATCH": "核实原文与状态中的限额",
    "CAP_MISMATCH": "核实预算上限",
    "UNKNOWN_RULE": "明确未知条款",
    "NOT_REPRODUCED": "补充同一路径的复现证据",
    "USER_HISTORY": "核对单用户历史使用次数",
    "BUDGET_USAGE": "核对活动预算已用及预占额度",
    "UNSUPPORTED_ACTION": "核实工具是否支持该操作",
    "UNSUPPORTED_ORDER": "核实其他优惠顺序的支持范围",
    "REFUND_UNSPECIFIED": "核实退货重算约定",
    "ZERO_PRICE": "核实零价商品计价规则",
}


def render_suggestion(suggestion):
    validate("suggestion", suggestion)
    reason = _REASONS.get(suggestion["missing_evidence_code"])
    if reason is None:
        raise ValueError("调查原因未知")
    return f"{suggestion['rule_id']}（{suggestion['plan_id']}）待调查，请{reason}。"


def _judge(payload):
    seen, conflicts = {}, []
    for proof in payload["mcp_proofs"]:
        pid = proof["plan_id"]
        if pid in seen and seen[pid] != proof and pid not in conflicts:
            conflicts.append(pid)
        seen[pid] = proof
    confirmed, pending = [], []
    for plan in payload["attack_plans"]:
        pid = plan["plan_id"]
        if pid not in seen or pid in conflicts:
            pending.append(plan)
        else:
            confirmed.append(
                {
                    "plan_id": pid,
                    "rule_id": plan["rule_id"],
                    "status": "verified",
                    "preconditions": plan["preconditions"],
                    "steps": plan["steps"],
                    "evidence": seen[pid],
                }
            )
    parts = payload["brs_components"]
    return {
        "vulnerabilities": confirmed,
        "candidates": pending,
        "conflicts": conflicts,
        "brs_components": parts,
        "brs_score_before": brs(parts) if confirmed and not pending else "N/A",
    }


def render_patch(before, operation):
    if operation == "retain_refund":
        return {
            "before_text": before,
            "after_text": before,
            "mechanism": "退款约定冲突或未定，保留原政策并转人工复核",
            "business_impact": "需统一全部退款条款后重新评估",
        }
    revision = "本款退款处理修订为" if refund_recalculation(before) is False else ""
    suffix = "（" + revision + "部分退货按保留商品重算优惠，仅扣回不再符合条件的优惠差额）"
    if operation == "recheck_single_refund":
        suffix += "（仅复核单次退款，不覆盖分批退货）"
    elif operation != "recalculate_refund":
        raise ValueError("未知补丁操作")
    return {
        "before_text": before,
        "after_text": before + suffix,
        "mechanism": "仅对部分退货复核剩余商品应享优惠",
        "business_impact": "需向退货用户展示重算依据及扣回明细",
    }


def refund_operation(rules, rid, retry):
    operation = "recheck_single_refund" if retry else "recalculate_refund"
    clauses = []
    for rule in rules:
        if rule["type"] != "refund":
            continue
        text = rule["text"]
        if rule["rule_id"] == rid:
            updated = render_patch(text, operation)["after_text"]
            text = updated[len(text) :] if refund_recalculation(text) is False else updated
        clauses.append(text)
    return operation if refund_recalculation("；".join(clauses)) is True else "retain_refund"


def _blue(payload):
    suggestions = []
    for plan in payload["candidates"]:
        code = plan["missing_evidence_code"]
        suggestions.append(
            {
                "plan_id": plan["plan_id"],
                "rule_id": plan["rule_id"],
                "missing_evidence_code": "NOT_REPRODUCED" if code == "READY" else code,
            }
        )
    patches = []
    if payload["retry_count"] < 2:
        rules = {rule["rule_id"]: rule["text"] for rule in payload["parser"]["parsed_rules"]}
        for finding in payload["vulnerabilities"]:
            pid, rid = finding["plan_id"], finding["rule_id"]
            retry = payload["retry_count"] and pid in payload["remaining_attack_paths"]
            op = refund_operation(payload["parser"]["parsed_rules"], rid, retry)
            patches.append(
                dict(plan_id=pid, target_rule_id=rid, operation=op, **render_patch(rules[rid], op))
            )
    return {"blue_patches": patches, "investigation_suggestions": suggestions}


def _retest(payload):
    vx = payload["verification"]
    count = payload["retry_count"]
    route = ("needs_review", "MAX_RETRY_EXCEEDED")
    if count < 2:
        if vx["ux_preservation_score"] < 0.8:
            route = ("needs_review", "UX_REGRESSION_FAILED")
        elif vx["retest_passed"] and not vx["remaining_attack_paths"]:
            route = ("passed", "OK")
        elif count == 0:
            route = ("retry", "RESIDUAL_RISK")
    rate = reduction(payload["max_loss_before_cents"], payload["max_loss_after_cents"])
    return {"decision": route[0], "reason": route[1], "exposure_reduction_bps": rate}


def local_agent(role, payload):
    validate(role + "_input", payload)
    if role == "parser":
        result = parse_fixture(payload["request"]["raw_rule_text"])
    elif role == "red":
        result = {"attack_plans": plans_for(payload)}
    elif role == "judge":
        result = _judge(payload)
    elif role == "blue":
        result = _blue(payload)
    elif role == "retest":
        result = _retest(payload)
    else:
        raise ValueError("未知角色")
    return dict(
        scenario_id=payload["scenario_id"], rule_version=payload["rule_version"], **deepcopy(result)
    )
