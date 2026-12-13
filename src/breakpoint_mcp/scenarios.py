from .promo import _integer, _object, _round_half_up, _text, _validate

FIELDS = {
    "user": {"used", "limit", "window_days"},
    "claim": {"used", "limit", "window_days"},
    "budget": {"capacity", "used", "reserved", "release"},
    "stock": {"capacity", "used", "reserved", "release"},
    "eligibility": {"eligible", "in_scope"},
    "gift": {"issued", "returned", "value_cents", "threshold"},
    "returns": {"sku"},
    "order": {"order"},
    "exclusive": {"order"},
    "boundary": set(),
}
OPTIONAL_FIELDS = {
    "user": {"unit"},
    "returns": {"quantities", "ratios_bps"},
    "boundary": {"min_paid_cents", "allow_negative_profit", "max_rounding_delta_cents"},
}
MISSING_EVIDENCE = {
    "user": "USER_HISTORY",
    "claim": "USER_HISTORY",
    "budget": "BUDGET_USAGE",
    "stock": "STOCK_STATE",
    "eligibility": "ELIGIBILITY_STATE",
    "gift": "GIFT_STATE",
    "returns": "MISSING_RETURNS",
    "order": "MISSING_ORDER",
    "exclusive": "MISSING_EXCLUSIVE",
    "boundary": "MISSING_BOUNDARY",
}
BATCH_FIELDS = {"quantities", "ratios_bps"}


def missing_state(action, state):
    missing = (FIELDS[action] | {"enforced"}) - state.keys()
    if action == "returns" and not BATCH_FIELDS.intersection(state):
        missing.add("quantities_or_ratios_bps")
    return sorted(missing)


def validate_state(action, state, *, partial=False):
    fields = FIELDS[action] | {"enforced"}
    optional = fields | OPTIONAL_FIELDS.get(action, set())
    _object(state, set(), optional, action)
    if not partial and missing_state(action, state):
        raise ValueError(f"{action} requires complete state")
    if action == "returns" and state.keys() >= BATCH_FIELDS:
        raise ValueError("provide either quantities or ratios_bps")
    for key, value in state.items():
        if key == "unit":
            if value not in ("items", "uses"):
                raise ValueError("user.unit must be items or uses")
        elif key in (
            "enforced",
            "eligible",
            "in_scope",
            "issued",
            "returned",
            "allow_negative_profit",
        ):
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be a boolean")
        elif key in BATCH_FIELDS:
            if not isinstance(value, list) or not 1 <= len(value) <= 20:
                raise ValueError(f"{key} must contain 1 to 20 batches")
            for batch in value:
                _integer(batch, key, 1, 10000)
            if key == "ratios_bps" and sum(value) > 10000:
                raise ValueError("ratios_bps total cannot exceed 10000 bps")
        elif key == "sku":
            _text(value, key)
        elif key == "order":
            if not isinstance(value, list) or not 1 <= len(value) <= 100:
                raise ValueError("order must contain 1 to 100 rule identifiers")
            for rule_id in value:
                _text(rule_id, "rule_id")
        else:
            _integer(value, key, int(key in ("limit", "window_days", "value_cents", "threshold")))
    if state.keys() >= {"release", "reserved"} and state["release"] > state["reserved"]:
        raise ValueError("release exceeds reservation")
    if state.get("returned") and state.get("issued") is False:
        raise ValueError("an unissued gift cannot be returned")


def price(gross, rules, trace, exclusive=False):
    paid = gross
    numerator, denominator = gross, 1
    applied = coupon_applied = locked = False
    for rule in rules:
        kind = rule["type"]
        before = paid
        blocked_coupon = kind == "coupon" and (
            (exclusive and coupon_applied) or (applied and not rule["stackable"])
        )
        if locked or blocked_coupon:
            trace.append(f"{rule['rule_id']} skipped (exclusive)")
            continue
        if kind == "member_rate":
            numerator *= rule["rate_bps"]
            denominator *= 10000
            paid = _round_half_up(paid * rule["rate_bps"], 10000)
        elif kind == "coupon" or gross >= rule["threshold"]:
            amount = rule["amount"] if kind == "coupon" else rule["discount"]
            numerator = max(0, numerator - amount * denominator)
            paid = max(0, paid - amount)
        if paid < before:
            applied = True
            if kind == "coupon":
                coupon_applied = True
                locked = not rule["stackable"]
        trace.append(f"{rule['rule_id']} {before} -> {paid}")
    reference = _round_half_up(numerator, denominator)
    trace.append(f"final half-up {numerator}/{denominator} -> {reference}")
    return paid, paid - reference


def return_batches(item, state):
    if "quantities" in state:
        batches = state["quantities"]
    else:
        batches = []
        for ratio in state["ratios_bps"]:
            units, remainder = divmod(item["quantity"] * ratio, 10000)
            if remainder:
                raise ValueError("ratios_bps must map to a whole number of original units")
            batches.append(units)
    if sum(batches) > item["quantity"]:
        raise ValueError("quantities sum exceeds purchase")
    return batches


def settle_returns(data, gross, paid, trace):
    items, rules, state = data["items"], data["promotion_rules"], data["state"]
    item = next((i for i in items if i["sku"] == state["sku"]), None)
    if item is None:
        raise ValueError("return SKU must match a purchased item")
    batches = return_batches(item, state)
    removed = refund = gain = 0
    ledger = []
    for units in batches:
        amount = item["unit_price"] * units
        removed += amount
        trace.append(f"reprice retained gross={gross - removed}")
        due = max(0, paid - price(gross - removed, rules, trace)[0])
        step = amount
        if data.get("cumulative"):
            step = due - refund
        elif state["enforced"]:
            trace.append(f"reprice current batch only gross={gross - amount}")
            step = max(0, paid - price(gross - amount, rules, trace)[0])
        refund += step
        gain = max(gain, refund - due)
        ledger.append(
            {
                "quantity": units,
                "refund_cents": max(0, step),
                "recovered_cents": max(0, -step),
                "cumulative_refund_cents": refund,
                "cumulative_due_cents": due,
                "clawed_back_cents": removed - refund,
            }
        )
        trace.append(f"returned={removed}, refund={refund}, due={due}, adjustment={step}")
    return refund, gain, sum(batches) * item["cost"], ledger


def settle_gift(state, items, rules, gross, paid, trace):
    line = items[-1]
    retained = gross - line["unit_price"] * line["quantity"]
    refund = max(0, paid - price(retained, rules, trace)[0])
    retained_gift = state["issued"] and not state["returned"]
    qualifies = retained >= state["threshold"]
    gain = state["value_cents"] if retained_gift and not qualifies else 0
    deduction = min(refund, gain) if state["enforced"] else 0
    trace.append(
        f"gift_issued={state['issued']}, gift_returned={state['returned']}, "
        f"retained_qualifies={qualifies}, deduction={deduction}, outstanding={gain - deduction}"
    )
    return (
        refund - deduction,
        gain - deduction,
        (state["value_cents"] * retained_gift - line["cost"] * line["quantity"]),
    )


def check_entitlement(action, state, items, gross, paid, trace):
    benefit = gross - paid
    unit = None
    if action in ("user", "claim"):
        unit = state.get("unit", "items") if action == "user" else "claims"
        available = state["limit"] - state["used"]
        need = sum(i["quantity"] for i in items) if unit == "items" else 1
        trace.append(
            f"unit={unit}, used={state['used']}, limit={state['limit']}, "
            f"window_days={state['window_days']}"
        )
    elif action in ("budget", "stock"):
        available = state["capacity"] - state["used"] - state["reserved"] + state["release"]
        need = benefit if action == "budget" else sum(i["quantity"] for i in items)
        trace.append(
            f"capacity={state['capacity']}, used={state['used']}, "
            f"reserved={state['reserved']}, released={state['release']}"
        )
    else:
        available = int(state["eligible"] and state["in_scope"])
        need = 1
        trace.append(f"eligible={state['eligible']}, in_scope={state['in_scope']}")
    denied = available < need
    reference = gross if denied else paid
    charged = reference if state["enforced"] else paid
    debit = need if benefit and not (denied and state["enforced"]) else 0
    trace.append(
        f"{action} available={available}, need={need}, debit={debit}, balance={available - debit}"
    )
    return (
        charged,
        reference,
        {
            **({"unit": unit} if unit else {}),
            "available": available,
            "requested": need,
            "debit": debit,
            "balance": available - debit,
        },
    )


def evaluate_boundary(state, gross, paid, cost, delta, trace):
    tolerance = state.get("max_rounding_delta_cents")
    reference = paid - delta
    minimum = min(gross, state.get("min_paid_cents", 0))
    floor = max(minimum, min(gross, cost) if state.get("allow_negative_profit") is False else 0)
    unified = state["enforced"] and tolerance is not None
    charged = reference if unified else paid
    if state["enforced"]:
        charged = max(charged, floor)
        reference = max(reference, floor)
    delta = charged - reference
    excess = tolerance is not None and abs(delta) > tolerance
    gain = max(0, floor - charged, -delta - tolerance if excess else 0)
    reason = None
    if charged < minimum:
        reason = "MIN_PAID_VIOLATED"
    elif state.get("allow_negative_profit") is False and charged < cost:
        reason = "NEGATIVE_PROFIT_VIOLATED"
    elif excess:
        reason = "ROUNDING_DELTA_EXCEEDED"
    violated = reason is not None
    if not OPTIONAL_FIELDS["boundary"].intersection(state) and (charged == 0 or charged < cost):
        reason = "UNSPECIFIED_BOUNDARY"
    trace.append(
        f"boundary floor={floor}, charged={charged}, reference={reference}, "
        f"delta={delta}, reason={reason}"
    )
    return (
        charged,
        reference,
        gain,
        violated,
        reason,
        {
            "pricing_policy": "final_half_up" if tolerance is not None else None,
            "settlement_method": "final_half_up" if unified else "step_half_up",
            "rounding_delta_cents": delta,
            "rounding_direction": "overpaid"
            if delta > 0
            else "underpaid"
            if delta < 0
            else "exact",
            "rounding_exceeded": excess,
        },
    )


def simulate_scenario(data):
    _object(
        data,
        {"currency", "items", "promotion_rules", "exploit_action", "state"},
        {"cumulative"},
        "scenario",
    )
    action, state = data["exploit_action"], data["state"]
    if not isinstance(action, str) or action not in FIELDS:
        raise ValueError("unknown scenario")
    validate_state(action, state)
    if "cumulative" in data and (
        action != "returns" or not state["enforced"] or data["cumulative"] is not True
    ):
        raise ValueError("invalid cumulative policy")
    items, rules = data["items"], data["promotion_rules"]
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        raise ValueError("invalid basket")
    _validate(
        {
            "currency": data["currency"],
            "items": items,
            "promotion_rules": rules,
            "exploit_action": "partial_refund",
            "refund_sku": items[0].get("sku"),
            "refund_policy": {"recalculate_or_claw_back_benefit": True},
        },
        ordered_rules=False,
    )
    gross = sum(i["unit_price"] * i["quantity"] for i in items)
    cost = sum(i["cost"] * i["quantity"] for i in items)
    trace = [f"gross={gross}", "reference pricing"]
    paid, delta = price(gross, rules, trace, action == "exclusive")
    reference = paid
    refund = gain = 0
    ledger = []
    rule_violation = False
    violation_reason = None
    pricing = {}
    if action in ("order", "exclusive"):
        by_id = {r["rule_id"]: r for r in rules}
        order = state["order"]
        if sorted(order) != sorted(by_id):
            raise ValueError("order must be a permutation of the promotion rules")
        trace.append(f"reference={reference}, enforced={state['enforced']}")
        if not state["enforced"]:
            paid, delta = price(gross, [by_id[k] for k in order], trace)
        gain = max(0, reference - paid)
        rule_violation = gain > 0
        violation_reason = f"{action.upper()}_VIOLATED" if rule_violation else None
    elif action == "returns":
        refund, gain, returned_cost, ledger = settle_returns(data, gross, paid, trace)
        cost -= returned_cost
        rule_violation = gain > 0
        violation_reason = "RETURN_OVERREFUND" if rule_violation else None
    elif action == "gift":
        refund, gain, gift_cost_delta = settle_gift(state, items, rules, gross, paid, trace)
        cost += gift_cost_delta
        rule_violation = gain > 0
        violation_reason = "UNRETURNED_GIFT" if rule_violation else None
    elif action == "boundary":
        paid, reference, gain, rule_violation, violation_reason, pricing = evaluate_boundary(
            state, gross, paid, cost, delta, trace
        )
    else:
        paid, reference, movement = check_entitlement(action, state, items, gross, paid, trace)
        gain = reference - paid
        ledger.append(movement)
        rule_violation = gain > 0
        violation_reason = f"{action.upper()}_LIMIT_VIOLATED" if rule_violation else None
    delta = pricing.get("rounding_delta_cents", delta)
    net, profit = paid - refund, paid - refund - cost
    trace.append(f"paid={paid}, refund={refund}, difference={gain}, rounding_delta={delta}")
    return {
        **pricing,
        "valid": True,
        "final_paid_cents": paid,
        "refund_cents": refund,
        "merchant_net_cents": net,
        "merchant_profit_cents": profit,
        "merchant_loss_cents": max(0, -profit),
        "exploit_gain_cents": gain,
        "reference_paid_cents": reference,
        "rounding_delta_cents": delta,
        "rule_violation": rule_violation,
        "violation_reason": violation_reason,
        "ledger": ledger,
        "calculation_trace": trace,
        "assumptions": ["合成状态，未授权优惠差额、规则违规与商家会计亏损分列，门槛按原价判断"],
    }
