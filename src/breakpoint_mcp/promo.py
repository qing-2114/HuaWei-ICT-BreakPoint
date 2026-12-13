from typing import Any

MAX_AMOUNT = 10**12
MAX_ITEMS = 100
MAX_RULES = 100
MAX_SCENARIOS = 100


def _object(value: Any, required: set[str], optional: set[str], name: str) -> dict:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be an object with string keys")
    missing = required - value.keys()
    unknown = value.keys() - required - optional
    if missing or unknown:
        raise ValueError(
            f"{name} fields invalid: missing={sorted(missing)}, unknown={sorted(unknown)}"
        )
    return value


def _integer(value: Any, name: str, minimum: int = 0, maximum: int = MAX_AMOUNT) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def _text(value: Any, name: str, maximum: int = 64) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or value.strip() != value:
        raise ValueError(f"{name} must be a non-empty string of at most {maximum} characters")
    return value


def _validate(payload: Any, *, ordered_rules: bool = True) -> dict:
    data = _object(
        payload,
        {
            "currency",
            "items",
            "promotion_rules",
            "exploit_action",
            "refund_sku",
            "refund_policy",
        },
        set(),
        "payload",
    )
    if data["currency"] != "CNY":
        raise ValueError("currency must be CNY")
    items = data["items"]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
        raise ValueError("items must contain 1 to 100 entries")
    skus = set()
    for index, item in enumerate(items):
        item = _object(item, {"sku", "unit_price", "quantity", "cost"}, set(), f"items[{index}]")
        sku = _text(item["sku"], f"items[{index}].sku")
        if sku in skus:
            raise ValueError("item sku values must be unique")
        skus.add(sku)
        _integer(item["unit_price"], f"items[{index}].unit_price", 1)
        _integer(item["quantity"], f"items[{index}].quantity", 1, 10000)
        _integer(item["cost"], f"items[{index}].cost")
        if item["cost"] > item["unit_price"]:
            raise ValueError("item cost cannot exceed unit price")
    rules = data["promotion_rules"]
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValueError("promotion_rules must contain at most 100 entries")
    rule_ids = set()
    stages = {"threshold_off": 0, "member_rate": 1, "coupon": 2}
    previous_stage = -1
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict) or rule.get("type") not in tuple(stages):
            raise ValueError(f"promotion_rules[{index}].type is unsupported")
        kind = rule["type"]
        fields = {
            "threshold_off": {"rule_id", "type", "threshold", "discount"},
            "member_rate": {"rule_id", "type", "rate_bps"},
            "coupon": {"rule_id", "type", "amount", "stackable"},
        }[kind]
        _object(rule, fields, set(), f"promotion_rules[{index}]")
        rule_id = _text(rule["rule_id"], f"promotion_rules[{index}].rule_id")
        if rule_id in rule_ids:
            raise ValueError("rule_id values must be unique")
        rule_ids.add(rule_id)
        if ordered_rules and stages[kind] < previous_stage:
            raise ValueError("promotion rules must follow threshold_off, member_rate, coupon order")
        previous_stage = stages[kind]
        if kind == "threshold_off":
            _integer(rule["threshold"], f"{rule_id}.threshold", 1)
            _integer(rule["discount"], f"{rule_id}.discount", 1)
        elif kind == "member_rate":
            _integer(rule["rate_bps"], f"{rule_id}.rate_bps", 1, 10000)
        else:
            _integer(rule["amount"], f"{rule_id}.amount", 1)
            if type(rule["stackable"]) is not bool:
                raise ValueError(f"{rule_id}.stackable must be a boolean")
    if data["exploit_action"] != "partial_refund":
        raise ValueError("exploit_action must be partial_refund")
    refund_sku = _text(data["refund_sku"], "refund_sku")
    if refund_sku not in skus:
        raise ValueError("refund_sku must match an item sku")
    policy = _object(
        data["refund_policy"],
        {"recalculate_or_claw_back_benefit"},
        {"cumulative"},
        "refund_policy",
    )
    if "cumulative" in policy and (
        policy["cumulative"] is not True or not policy["recalculate_or_claw_back_benefit"]
    ):
        raise ValueError("cumulative refunds require recalculation")
    if type(policy["recalculate_or_claw_back_benefit"]) is not bool:
        raise ValueError("recalculate_or_claw_back_benefit must be a boolean")
    if (
        sum(item["unit_price"] * item["quantity"] for item in items) > MAX_AMOUNT
        or sum(item["cost"] * item["quantity"] for item in items) > MAX_AMOUNT
    ):
        raise ValueError("item totals exceed the supported amount range")
    return data


def _round_half_up(numerator: int, denominator: int) -> int:
    return (2 * numerator + denominator) // (2 * denominator)


def _calculate(data: dict) -> dict:
    gross = sum(item["unit_price"] * item["quantity"] for item in data["items"])
    cost = sum(item["cost"] * item["quantity"] for item in data["items"])
    payable = gross
    trace = [f"gross={gross} cents"]
    prior_promotion_applied = False
    for rule in data["promotion_rules"]:
        kind = rule["type"]
        if kind == "threshold_off" and gross >= rule["threshold"]:
            discount = min(payable, rule["discount"])
            payable -= discount
            prior_promotion_applied = True
            trace.append(f"{rule['rule_id']}: threshold discount {discount} cents")
        elif kind == "member_rate":
            after = _round_half_up(payable * rule["rate_bps"], 10000)
            trace.append(f"{rule['rule_id']}: member rate {payable - after} cents")
            payable = after
            prior_promotion_applied = True
        elif kind == "coupon" and (rule["stackable"] or not prior_promotion_applied):
            discount = min(payable, rule["amount"])
            payable -= discount
            prior_promotion_applied = True
            trace.append(f"{rule['rule_id']}: coupon discount {discount} cents")
        elif kind == "coupon":
            trace.append(f"{rule['rule_id']}: skipped non-stackable coupon")
    item = next(item for item in data["items"] if item["sku"] == data["refund_sku"])
    item_gross = item["unit_price"] * item["quantity"]
    item_cost = item["cost"] * item["quantity"]
    if data["refund_policy"]["recalculate_or_claw_back_benefit"]:
        remaining_items = [entry.copy() for entry in data["items"] if entry["sku"] != item["sku"]]
        after_data = {
            **data,
            "items": remaining_items,
            "exploit_action": "partial_refund",
            "refund_sku": remaining_items[0]["sku"] if remaining_items else item["sku"],
        }
        refund = payable - _promotional_total(after_data) if remaining_items else payable
        refund = max(0, refund)
        if data["refund_policy"].get("cumulative"):
            refund = min(payable, item_gross, refund)
            trace.append(f"cumulative refund capped by paid and returned gross: {refund}")
        trace.append(f"refund: promotion recalculated, {refund} cents")
    else:
        refund = item_gross
        trace.append(f"refund: gross item price without benefit clawback, {refund} cents")
    allocation = _round_half_up(payable * item_gross, gross)
    merchant_net = payable - refund
    merchant_profit = merchant_net - (cost - item_cost)
    gain = (
        0
        if data["refund_policy"]["recalculate_or_claw_back_benefit"]
        else max(0, refund - allocation)
    )
    return {
        "valid": True,
        "final_paid_cents": payable,
        "refund_cents": refund,
        "merchant_net_cents": merchant_net,
        "merchant_profit_cents": merchant_profit,
        "merchant_loss_cents": max(0, -merchant_profit),
        "exploit_gain_cents": gain,
        "calculation_trace": trace,
        "assumptions": [
            "threshold eligibility uses pre-discount merchandise total",
            "promotion order is threshold_off, member_rate, then coupon",
            "rate calculations use integer half-up rounding",
            "non-clawback refunds use the returned item's gross price",
            "refunded item's original payment is allocated pro rata with half-up rounding",
        ],
    }


def _promotional_total(data: dict) -> int:
    total = sum(entry["unit_price"] * entry["quantity"] for entry in data["items"])
    payable = total
    prior_promotion_applied = False
    for rule in data["promotion_rules"]:
        if rule["type"] == "threshold_off" and total >= rule["threshold"]:
            payable -= min(payable, rule["discount"])
            prior_promotion_applied = True
        elif rule["type"] == "member_rate":
            payable = _round_half_up(payable * rule["rate_bps"], 10000)
            prior_promotion_applied = True
        elif rule["type"] == "coupon" and (rule["stackable"] or not prior_promotion_applied):
            payable -= min(payable, rule["amount"])
            prior_promotion_applied = True
    return payable


def simulate_promo_exploit(payload: dict) -> dict:
    if isinstance(payload, dict) and "state" in payload:
        from .scenarios import simulate_scenario

        return simulate_scenario(payload)
    return _calculate(_validate(payload))


def boundary_risk(order, result):
    state = order["state"]
    tolerance = state.get("max_rounding_delta_cents")
    if tolerance is not None:
        actual = result["final_paid_cents"] - result["reference_paid_cents"]
        if actual != result["rounding_delta_cents"] or abs(actual) > tolerance:
            return True
    return result["rule_violation"] or result["exploit_gain_cents"] > 0


def verify_rule_patch(payload: dict) -> dict:
    data = _object(
        payload,
        {"attack_before", "attack_after", "normal_user_scenarios"},
        {"ux_threshold"},
        "payload",
    )
    before = simulate_promo_exploit(data["attack_before"])
    after = simulate_promo_exploit(data["attack_after"])
    extended = "state" in data["attack_before"]
    if extended or "state" in data["attack_after"]:
        for key in ("attack_before", "attack_after"):
            if "state" not in data[key]:
                raise ValueError("inconsistent action")
        original = data["attack_before"]
        patched = data["attack_after"]
        patched_state = patched.get("state")
        if (
            not isinstance(patched_state, dict)
            or type(patched_state.get("enforced")) is not bool
            or dict(original, state=dict(original["state"], enforced=patched_state["enforced"]))
            != {k: v for k, v in patched.items() if k != "cumulative"}
        ):
            raise ValueError("patch changed original scenario")
    scenarios = data["normal_user_scenarios"]
    if not isinstance(scenarios, list) or not 1 <= len(scenarios) <= MAX_SCENARIOS:
        raise ValueError("normal_user_scenarios must contain 1 to 100 entries")
    threshold = data.get("ux_threshold", 0.8)
    if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
        raise ValueError("ux_threshold must be a number from 0 to 1")
    preserved = 0
    for index, scenario in enumerate(scenarios):
        scenario = _object(
            scenario, {"before", "after"}, {"expected"}, f"normal_user_scenarios[{index}]"
        )
        original = simulate_promo_exploit(scenario["before"])
        patched = simulate_promo_exploit(scenario["after"])
        if "expected" in scenario:
            expected = _object(
                scenario["expected"], {"final_paid_cents", "refund_cents"}, set(), "expected"
            )
            if original.get("rule_violation") or any(
                original[k] != _integer(value, k) for k, value in expected.items()
            ):
                raise ValueError("normal baseline is not compliant")
            if patched.get("rule_violation"):
                continue
        if (
            original["final_paid_cents"] == patched["final_paid_cents"]
            and original["refund_cents"] == patched["refund_cents"]
        ):
            preserved += 1
    remaining = (
        []
        if after["merchant_loss_cents"] == 0
        else [data["attack_after"].get("refund_sku", data["attack_after"]["exploit_action"])]
    )
    patch_effective = before["merchant_loss_cents"] > 0 and after["merchant_loss_cents"] == 0
    if extended and data["attack_after"]["exploit_action"] == "boundary":
        remaining = ["boundary"] if boundary_risk(data["attack_after"], after) else []
        patch_effective = boundary_risk(data["attack_before"], before) and not remaining
        threshold = max(0.8, threshold)
    elif extended:
        if after["exploit_gain_cents"] and not remaining:
            remaining = [data["attack_after"]["exploit_action"]]
        patch_effective = before["exploit_gain_cents"] > 0 and not remaining
        threshold = max(0.8, threshold)
    ux_score = _round_half_up(preserved * 10000, len(scenarios)) / 10000
    return {
        "patch_effective": patch_effective,
        "retest_passed": patch_effective and ux_score >= threshold,
        "ux_threshold": threshold,
        "post_patch_loss_cents": after["merchant_loss_cents"],
        "remaining_attack_paths": remaining,
        "normal_user_scenarios_total": len(scenarios),
        "normal_user_scenarios_preserved": preserved,
        "ux_preservation_score": ux_score,
        "calculation_trace": [
            f"pre_patch_exploit_gain={before['exploit_gain_cents']} cents",
            f"post_patch_merchant_loss={after['merchant_loss_cents']} cents",
            f"normal_user_scenarios_preserved={preserved}/{len(scenarios)}",
        ],
    }
