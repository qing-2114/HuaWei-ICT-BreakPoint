import re

from agentarts.agents.parser.guard import parse_fixture, refund_patch_allowed
from agentarts.agents.policy import render_patch
from agentarts.contracts.validation import validate
from agentarts.knowledge.search import retrieve
from agentarts.scripts.safety_scan import sensitive
from agentarts.workflow.engine import promo, risk

if promo.__name__.startswith("src."):
    from src.breakpoint_mcp.scenarios import (
        MISSING_EVIDENCE,
        missing_state,
        return_batches,
        validate_state,
    )
else:
    from breakpoint_mcp.scenarios import (
        MISSING_EVIDENCE,
        missing_state,
        return_batches,
        validate_state,
    )

simulate_promo_exploit = promo.simulate_promo_exploit
MAX_AMOUNT = promo.MAX_AMOUNT
verify_rule_patch = promo.verify_rule_patch
estimate_financial_exposure = risk.estimate_financial_exposure
calculate_risk_metrics = risk.calculate_risk_metrics

TRIGGER = (
    r"先满减|先会员|顺序对照|库存|资格|仅限新客|赠品|分次退货|"
    r"多次退货|累计退货|互斥|不可叠加|不得叠加|多券|零实付|最低实付|禁止零元"
)


def extended(payload):
    if not isinstance(payload, dict):
        return False
    req = payload.get("request")
    raw = req.get("raw_rule_text") if isinstance(req, dict) else None
    return "synthetic_state" in payload or (isinstance(raw, str) and bool(re.search(TRIGGER, raw)))


ACTIONS = {
    "claim": (
        "限领",
        "同一账户再次领券",
        "核对窗口内领取次数",
        "按账户和活动窗口原子计数，重复领取不再发券",
    ),
    "user": (
        "限购|限用",
        "同一账户再次下单",
        "对照窗口内已用次数",
        "在核销前校验用户限额，取消后归还名额",
    ),
    "budget": (
        "预算",
        "模拟预占及释放",
        "核对可用预算与优惠金额",
        "发放前原子预占预算，不足时停止优惠，取消后释放",
    ),
    "stock": (
        "库存",
        "模拟库存预占及释放",
        "核对可用件数",
        "仅对库存足够的商品预占名额，撤单时释放",
    ),
    "eligibility": (
        "资格|仅限新客",
        "模拟活动资格和适用范围",
        "核对不符合条件时的实付",
        "核销前同时复核资格和适用范围",
    ),
    "gift": (
        "赠品",
        "退回凑单行使赠品条件失效",
        "核对赠品是否已退回",
        "赠品资格失效时核对实物退回，未退部分在退款范围内结算",
    ),
    "returns": (
        "部分退货|多次退货|分次退货|累计退货",
        "按批次退回指定件数",
        "对照累计应退、实退及扣回额",
        "按保留商品重算本次应退金额",
    ),
    "exclusive": (
        "互斥|不可叠加|不得叠加|多券",
        "对照同一购物篮的多券组合",
        "核对互斥与叠加差额",
        "互斥组只核销顺序中首个生效优惠",
    ),
    "order": (
        "先满减|先会员|顺序对照",
        "交换优惠应用顺序",
        "对照同一购物篮逐步计价",
        "锁定约定优惠顺序及逐步半入舍入",
    ),
    "boundary": (
        "边界|临界|零实付|舍入|最低实付|禁止零元|负收益",
        "在门槛上下与实付底线逐分取样",
        "核对实付、利润、业务底线与累计舍入偏差",
        "核销结算时强制执行最低实付与负毛利底线及统一舍入口径",
    ),
}


def build_plans(d):
    def bind_constraint(name, text, values):
        text = re.sub(r"\s+", "", text).rstrip("。")
        if name in ("user", "claim"):
            matches = list(re.finditer(r"限[购用领]([0-9]{1,12}|一)(次|件|张)", text))
            if len(matches) != 1:
                return "UNCERTAIN_RULE", "请明确单次核销、商品件数或领券张数及上限"
            number, label = matches[0][1], matches[0][2]
            limit = 1 if number == "一" else int(number)
            unit = {"件": "items", "次": "uses", "张": "claims"}[label]
            window = re.search(r"([0-9]{1,10})天", text)
            if (
                (name == "claim") != (unit == "claims")
                or values.get("unit", unit) != unit
                or values.get("limit", limit) != limit
                or (window and values.get("window_days") != int(window[1]))
            ):
                return "LIMIT_MISMATCH", "请核对原文与历史用量的单位、窗口及限额"
            if name == "user":
                values["unit"] = unit
            return "", f"按{label}计量，限额{limit}{label}"
        if name not in ("budget", "gift"):
            return "", ""
        budget = name == "budget"
        field = "capacity" if budget else "threshold"
        kind = "预算上限" if budget else "赠品门槛"
        money = r"([0-9]{1,13})(?:[.]([0-9]{1,2}))?(万元|万|元|分)?"
        pattern = (
            r"预算(?:上限)?(?:为|共|是|[:：])?" + money + r"(?:整)?$"
            if budget
            else r"满" + money + r"(?:即|可)?(?:赠送|送|赠)赠品"
        )
        match = re.search(pattern, text)
        amounts = []
        if match and not (match[3] == "分" and match[2]):
            cents = int(match[1]) * 100 + int((match[2] or "0").ljust(2, "0"))
            if match[3] in ("万元", "万"):
                cents *= 10000
            elif match[3] == "分":
                cents //= 100
            amounts.append(("条款", cents))
        elif re.search(r"[0-9一二三四五六七八九十百千万]", text):
            return "UNCERTAIN_RULE", f"请明确{kind}金额与单位"
        if budget:
            amounts.append(("表单", params["budget_cap_cents"]))
        if field in values:
            amounts.append(("状态", values[field]))
        if amounts and any(v != amounts[0][1] for _, v in amounts):
            detail = "、".join(f"{key}{value}分" for key, value in amounts)
            return ("CAP_MISMATCH" if budget else "GIFT_MISMATCH"), f"{kind}冲突，{detail}"
        return "", ""

    rules = d["parser"]["parsed_rules"]
    state = d.get("synthetic_state", {})
    if not isinstance(state, dict) or set(state) - set(ACTIONS) or len(rules) > 20:
        raise ValueError("state")
    if any(not isinstance(values, dict) for values in state.values()):
        raise ValueError("state must contain objects")
    params = d["request"]["business_params"]
    price = params["average_order_value_cents"]
    ratio = params["cost_ratio_bps"]

    def item(sku, amount, count=1):
        return {
            "sku": sku,
            "unit_price": amount,
            "quantity": count,
            "cost": (amount * ratio + 5000) // 10000,
        }

    basket = [item("main", price), item("filler", 2500, 4)]
    offers, unknown = [], []
    for rule in rules:
        rid = rule["rule_id"]
        text = rule["text"].rstrip("。")
        threshold = re.fullmatch(
            r"(?:全场)?满(\d{1,7})元?减(\d{1,7})元?(?:，核验舍入边界、零元与负收益)?", text
        )
        rate = re.fullmatch(r"会员([1-9])(?:\.([0-9]{1,2})|([0-9]?))折", text)
        coupon = re.fullmatch(r"(?:可叠加|使用|领取)?(?:直播券|优惠券)(?:(\d{1,6})元)?", text)
        if threshold:
            offers.append(
                {
                    "type": "threshold_off",
                    "rule_id": rid,
                    "threshold": int(threshold[1]) * 100,
                    "discount": int(threshold[2]) * 100,
                }
            )
        elif rate:
            offers.append(
                {
                    "type": "member_rate",
                    "rule_id": rid,
                    "rate_bps": int((rate[1] + (rate[2] or rate[3])).ljust(4, "0")),
                }
            )
        elif coupon and (coupon[1] or "直播券" in text):
            offers.append(
                {
                    "type": "coupon",
                    "rule_id": rid,
                    "amount": int(coupon[1] or 40) * 100,
                    "stackable": True,
                }
            )
        elif not any(re.search(v[0], text) for v in ACTIONS.values()):
            unknown.append(rule)
    offers.sort(key=lambda o: ["threshold_off", "member_rate", "coupon"].index(o["type"]))
    ids = [o["rule_id"] for o in offers]
    if not offers or len(offers) > 6:
        raise ValueError("offer")
    plans = []

    def add(name, rule, values, items, gap="", suffix="", rule_list=None, note=""):
        rid = rule["rule_id"]
        op = ACTIONS[name]
        pid = name + "_" + rid + suffix
        try:
            validate_state(name, values, partial=True)
            for offer in offers:
                for field in ("threshold", "discount", "amount", "rate_bps"):
                    if field in offer and offer[field] <= 0:
                        raise ValueError(f"{offer['rule_id']}.{field} must be positive")
            if (
                name in ("order", "exclusive")
                and "order" in values
                and sorted(values["order"]) != sorted(ids)
            ):
                raise ValueError("order must be a permutation of the promotion rules")
            if name == "returns" and not missing_state(name, values):
                item = next((x for x in items if x["sku"] == values["sku"]), None)
                if not item:
                    raise ValueError("sku must match a purchased item")
                return_batches(item, values)
        except ValueError as exc:
            d["error"] = {"code": "INVALID_INPUT", "plan_id": pid, "message": str(exc)}
            raise
        missing = missing_state(name, values)
        code = gap or (MISSING_EVIDENCE[name] if missing else "READY")
        if code == "READY":
            validate_state(name, values)
        active_offers = rule_list if rule_list is not None else offers
        sim = (
            {
                "currency": "CNY",
                "items": items,
                "promotion_rules": active_offers,
                "exploit_action": name,
                "state": values,
            }
            if code == "READY"
            else None
        )
        plans.append(
            {
                "plan_id": name + "_" + rid + suffix,
                "rule_id": rid,
                "rule_ids": list(dict.fromkeys([*ids, rid])),
                "strategy": name,
                "preconditions": [
                    *([note] if note else []),
                    "合成购物篮，原价判门槛，直播券未标面额时假设40元",
                    "按约定优惠顺序对照，互斥时只取首个生效优惠",
                ],
                "steps": list(op[1:3]),
                "missing_evidence_code": code,
                "missing": missing,
                "simulate_promo_exploit": sim,
                "status": "unverified",
            }
        )

    matched = set()
    for rule in rules:
        text = rule["text"]
        for name, spec in ACTIONS.items():
            if not re.search(spec[0], text) or rule in unknown:
                continue
            matched.add(name)
            values = dict(state.get(name, {}))
            gap = ""
            if re.search(r"未明确|是否|不支持|禁止退|不得退|不允许|无上限|不限|未知", text):
                gap = "UNCERTAIN_RULE"
            rule_list = offers
            if name in ("order", "exclusive"):
                if len(ids) < 2:
                    gap = "MISSING_OFFERS"
                elif name == "order" and "先会员" in text:
                    rule_list = sorted(
                        offers,
                        key=lambda o: ["member_rate", "threshold_off", "coupon"].index(o["type"]),
                    )
                    ref_ids = [o["rule_id"] for o in rule_list]
                    values.setdefault("order", [ref_ids[1], ref_ids[0], *ref_ids[2:]])
                else:
                    if name == "order" and len(ids) >= 2:
                        values.setdefault("order", [ids[1], ids[0], *ids[2:]])
                    else:
                        values.setdefault("order", ids)
            conflict, note = bind_constraint(name, text, values)
            gap = gap or conflict
            if name == "returns" and ("不支持" in text or "禁止" in text):
                gap = "UNSUPPORTED_ACTION"
            if name == "boundary":
                totals = {1, 5, price}
                for offer in offers:
                    center = offer.get("threshold", offer.get("amount", price))
                    totals.update(range(max(1, center - 1), center + 2))
                b_state = dict(values)
                b_state.setdefault("enforced", not values)
                for total in sorted(totals):
                    add(
                        name,
                        rule,
                        dict(b_state),
                        [item("main", total)],
                        gap,
                        "_" + str(total),
                    )
                continue
            add(name, rule, values, basket, gap, rule_list=rule_list, note=note)
    if set(state) - matched:
        raise ValueError("state without rule")
    for rule in unknown:
        add("boundary", rule, {}, basket, "UNKNOWN_RULE")
    if not plans:
        add("boundary", rules[0], {"enforced": True}, basket)
    if len(plans) > 20:
        raise ValueError("too many plans")
    return plans


def simulate_plans(d):
    d["simulations"] = []
    d["proofs"] = []
    for p in d["attack_plans"]:
        request = p["simulate_promo_exploit"]
        if request is None:
            continue
        try:
            result = simulate_promo_exploit(request)
        except ValueError as exc:
            d["error"] = {"code": "INVALID_INPUT", "plan_id": p["plan_id"], "message": str(exc)}
            raise
        d["tool_trace"].append("simulate_promo_exploit")
        d["simulations"].append({"plan_id": p["plan_id"], "result": result})
        if (
            result["valid"]
            and (result["exploit_gain_cents"] > 0 or result["rule_violation"])
            and result["calculation_trace"]
        ):
            d["proofs"].append({"plan": p, "result": result})
    if d["proofs"]:
        d["proof"] = max(d["proofs"], key=lambda x: x["result"]["exploit_gain_cents"])


def estimate(d, phase, gain):
    q = d["request"]
    b = q["business_params"]
    args = {
        "expected_orders": b["expected_orders"],
        "random_seed": q["random_seed"],
        "budget_cap_cents": b["budget_cap_cents"],
        "has_budget_cap": True,
        "simulation_runs": 5000,
        "time_horizon_hours": 24,
        "exploit_difficulty": 3,
        "loss_per_order_cents": gain,
    }
    exp = estimate_financial_exposure(args)
    d["exposure_" + phase] = exp
    d["max_loss_" + phase + "_cents"] = exp["max_loss_cents"]
    d["tool_trace"].append("estimate_financial_exposure")


def judge_plans(d):
    verified = {p["plan"]["plan_id"] for p in d["proofs"]}
    d["vulnerabilities"] = [
        {
            "plan_id": x["plan"]["plan_id"],
            "rule_id": x["plan"]["rule_id"],
            "status": "verified",
            "evidence": x["result"],
        }
        for x in d["proofs"]
    ]
    d["candidates"] = [x for x in d["attack_plans"] if x["plan_id"] not in verified]
    d["gaps"] = [x["plan_id"] for x in d["candidates"] if x["missing_evidence_code"] != "READY"]
    d["counts"] = {
        "candidates": len(d["attack_plans"]),
        "reproduced": len(verified),
        "missing": len(d["gaps"]),
    }


def make_patch(d, plan, retry):
    name = plan["strategy"]
    rid = plan["rule_id"]
    rules = d["parser"]["parsed_rules"]
    text = next(r["text"] for r in rules if r["rule_id"] == rid)
    if name == "returns" and not refund_patch_allowed(rules, rid, single=False):
        return dict(
            plan_id=plan["plan_id"],
            target_rule_id=rid,
            operation="retain_refund",
            **render_patch(text, "retain_refund"),
        )
    mechanism = ACTIONS[name][3]
    if retry:
        mechanism += "，以累计应退减去历史实退，并核对已扣回金额"
    return {
        "plan_id": plan["plan_id"],
        "target_rule_id": rid,
        "operation": "cumulative" if retry else name,
        "before_text": text,
        "after_text": text + "（" + mechanism + "）",
        "mechanism": mechanism,
        "business_impact": "需展示核验依据，保留符合条件用户的优惠",
    }


def action_parameters(operation):
    if operation == "retain_refund":
        parameters = {}
    elif operation in ("recalculate_refund", "recheck_single_refund"):
        parameters = {"refund_policy": {"recalculate_or_claw_back_benefit": True}}
    else:
        parameters = {"enforced": True}
        if operation == "cumulative":
            parameters["cumulative"] = True
    return parameters


def bind_action(patch, original_version, version):
    operation = patch["operation"]
    return dict(
        patch,
        original_rule_version=original_version,
        suggestion_id=":".join([original_version, version, patch["plan_id"], operation]),
        suggestion_version=version,
        parameters=action_parameters(operation),
        normalized_text=patch["after_text"].strip(),
    )


def apply_action(before, patch):
    params = patch["parameters"]
    if not params:
        return before
    if "refund_policy" in params:
        return dict(before, refund_policy=params["refund_policy"])
    after = dict(before, state=dict(before["state"], enforced=params["enforced"]))
    if params.get("cumulative"):
        after["cumulative"] = True
    return after


BOUNDARY_BASELINE = (
    (30104, 15000, 8800, 23313, 0),
    (30306, 18000, 8750, 23203, 0),
    (29999, 18000, None, 29999, 0),
    (30000, 20000, None, 25000, 0),
    (30001, 25001, None, 25001, 0),
)


def boundary_pairs(enforced):
    pairs = []
    for price, cost, rate, paid, refund in BOUNDARY_BASELINE:
        if rate:
            rules = [
                {"rule_id": rid, "type": "member_rate", "rate_bps": rate} for rid in ("R1", "R2")
            ]
            state = {"max_rounding_delta_cents": 0}
        else:
            rules = [
                {"rule_id": "R1", "type": "threshold_off", "threshold": 30000, "discount": 5000}
            ]
            state = {"min_paid_cents": 100, "allow_negative_profit": False}
        base = {
            "currency": "CNY",
            "items": [{"sku": "main", "unit_price": price, "quantity": 1, "cost": cost}],
            "promotion_rules": rules,
            "exploit_action": "boundary",
            "state": dict(state, enforced=False),
        }
        changed = dict(base, state=dict(base["state"], enforced=enforced))
        pairs.append(
            {
                "before": base,
                "after": changed,
                "expected": {"final_paid_cents": paid, "refund_cents": refund},
            }
        )
    return pairs


def normal_pairs(before, after):
    action = before["exploit_action"]
    if action == "boundary":
        return boundary_pairs(after["state"]["enforced"])
    cases = []
    total = sum(x["unit_price"] * x["quantity"] for x in before["items"])
    headroom = (MAX_AMOUNT - total) // before["items"][0]["quantity"]
    for i in range(5):
        state = dict(before["state"])
        items = [dict(x) for x in before["items"]]
        items[0]["unit_price"] += i - max(0, 4 - headroom)
        items[0]["cost"] = min(items[0]["cost"], items[0]["unit_price"])
        if action in ("claim", "user"):
            need = 1
            if action == "user" and state.get("unit", "items") == "items":
                if state["limit"] < sum(x["quantity"] for x in items):
                    items = items[:1]
                need = sum(x["quantity"] for x in items)
            available = state["limit"] - need
            state.update(used=(0, min(1, available), available // 2, available, 0)[i])
        elif action in ("stock", "budget"):
            state.update(used=0, reserved=0, release=0, capacity=10**12)
        elif action == "eligibility":
            state.update(eligible=True, in_scope=True)
        elif action == "gift":
            state.update(issued=True, returned=True)
        elif action == "order":
            state.update(order=[r["rule_id"] for r in before["promotion_rules"]])
        rules = before["promotion_rules"]
        if action == "exclusive":
            rules = [rules[i % len(rules)]]
            state.update(order=[rules[0]["rule_id"]])
        if action == "returns" and i < 4:
            state.pop("ratios_bps", None)
            state.update(quantities=[1])
            rules = [r for r in rules if r["type"] == "threshold_off"]
        base = dict(before, items=items, state=state, promotion_rules=rules)
        changed = dict(base, state=dict(state, enforced=after["state"]["enforced"]))
        if after.get("cumulative"):
            changed["cumulative"] = True
        cases.append({"before": base, "after": changed})
    return cases


def verification_error(pid, exc):
    return {
        "code": "INVALID_INPUT",
        "plan_id": pid,
        "message": f"verify_rule_patch.normal_user_scenarios / attack_after: {exc}",
    }


def verify_plans(d):
    remaining = []
    results = {}
    for proof in d["proofs"]:
        p = proof["plan"]
        pid = p["plan_id"]
        before = p["simulate_promo_exploit"]
        results[pid] = {"plan": p, "after": before}
    for index in range(2):
        patches = []
        for pid, row in results.items():
            plan, after = row["plan"], row["after"]
            before = plan["simulate_promo_exploit"]
            if index and (
                pid not in remaining or plan["strategy"] != "returns" or after.get("cumulative")
            ):
                continue
            retry = plan["strategy"] == "returns" and (index > 0 or before["state"]["enforced"])
            patch = make_patch(d, plan, retry)
            after = row["after"] = apply_action(
                before, {"parameters": action_parameters(patch["operation"])}
            )
            patches.append(patch)
            row["patch"] = patch
            try:
                args = {
                    "attack_before": before,
                    "attack_after": after,
                    "normal_user_scenarios": normal_pairs(before, after),
                    "ux_threshold": 0.8,
                }
                row["verification"] = verify_rule_patch(args)
                row["simulation"] = simulate_promo_exploit(after)
            except ValueError as exc:
                d["error"] = verification_error(pid, exc)
                return
            d["tool_trace"].extend(["verify_rule_patch", "simulate_promo_exploit"])
        if not patches:
            break
        remaining = [k for k, x in results.items() if not x["verification"]["patch_effective"]]
        ux = min(x["verification"]["ux_preservation_score"] for x in results.values())
        version = "v" + str(int(d["rule_version"][1:]) + index + 1)
        d["rounds"].append(
            {
                "version": version,
                "patches": patches,
                "remaining": remaining,
                "results": [
                    {
                        "plan_id": k,
                        "after": x["after"],
                        "result": x["simulation"],
                        "verification": x["verification"],
                    }
                    for k, x in results.items()
                ],
            }
        )
        if not remaining or ux < 0.8:
            break
    if not results:
        return
    worst = max(results.values(), key=lambda x: x["simulation"]["exploit_gain_cents"])
    weakest = min(results.values(), key=lambda x: x["verification"]["ux_preservation_score"])
    v = dict(
        weakest["verification"],
        patch_effective=not remaining,
        remaining_attack_paths=remaining,
        retest_passed=not remaining and ux >= 0.8 and not d["gaps"],
        post_patch_loss_cents=max(x["simulation"]["merchant_loss_cents"] for x in results.values()),
    )
    d.update(
        blue_patches=[x["patch"] for x in results.values()],
        verification=v,
        patch_version=version,
        retry_count=index if len(d["rounds"]) == 2 else 0,
        simulation_after=worst["simulation"],
        ux_preservation_score=ux,
        remaining_vulnerabilities=remaining,
    )


def finish_plans(d):
    v = d.get("verification")
    code = "UNVERIFIED_RISK"
    if v:
        if v["retest_passed"]:
            d.update(status="completed", retest_status="passed", error=None)
            return
        d["retest_status"] = "failed"
        if v["ux_preservation_score"] < 0.8:
            code = "UX_REGRESSION_FAILED"
        elif v["remaining_attack_paths"]:
            code = "MAX_RETRY_EXCEEDED" if len(d["rounds"]) == 2 else "RESIDUAL_RISK"
            d["retry_count"] = len(d["rounds"])
    d.update(status="needs_review", error={"code": code})


def audit(payload):
    d = {
        "status": "failed",
        "error": None,
        "source": "LOCAL_REAL_MCP",
        "retest_status": "not_run",
        "retry_count": 0,
        "rounds": [],
        "blue_patches": [],
        "tool_trace": [],
        "candidates": [],
        "vulnerabilities": [],
        "disclaimer": "仅基于合成订单的参数化模拟，修补建议需业务审核。",
    }
    try:
        validate("workflow_input", {k: v for k, v in payload.items() if k != "synthetic_state"})
        raw = payload["request"]["raw_rule_text"]
        parser = parse_fixture(raw)
        if sensitive(raw) or parser["reason"] != "OK":
            d["error"] = {"code": "NO_PROMO_RULE"}
            return d
        d.update(
            payload,
            parser=parser,
            parsed_rules=parser["parsed_rules"],
            missing_fields=parser["missing_fields"],
        )
        d["attack_plans"] = build_plans(d)
        d["knowledge"] = {k: [c["id"] for c in retrieve(k, raw)] for k in "BAC"}
        simulate_plans(d)
    except (ValueError, TypeError, KeyError, OverflowError):
        return {
            "status": "failed",
            "error": d.get("error") or {"code": "INVALID_INPUT"},
            "retest_status": "not_run",
        }
    judge_plans(d)
    if d["proofs"]:
        estimate(d, "before", d["proof"]["result"]["exploit_gain_cents"])
        if d["gaps"]:
            finish_plans(d)
            return d
        verify_plans(d)
        if d["error"]:
            return {"status": "failed", "error": d["error"], "retest_status": "not_run"}
        estimate(d, "after", d["simulation_after"]["exploit_gain_cents"])
        metrics = calculate_risk_metrics(
            {
                "loss_before_cents": d["max_loss_before_cents"],
                "loss_after_cents": d["max_loss_after_cents"],
            }
        )
        d["exposure_reduction_rate"] = metrics["exposure_reduction_rate"]
        d["tool_trace"].append("calculate_risk_metrics")
    finish_plans(d)
    return d
