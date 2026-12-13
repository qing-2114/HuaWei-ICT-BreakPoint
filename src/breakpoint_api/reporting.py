from breakpoint_mcp.promo import _promotional_total, _round_half_up

BRS_VERSION = "BRS-1.0"
BRS_BASIS = "normalized_deterministic"


def compute_brs_components(max_loss_cents, budget_cap_cents, verified_count, total_plans):
    if max_loss_cents is None or total_plans <= 0:
        return None, None
    exposure = min(100, round(max_loss_cents * 100 / max(budget_cap_cents, 1)))
    parts = {
        "exposure": exposure,
        "exploitability": min(100, 30 + verified_count * 35) if verified_count else 0,
        "impact": min(100, 25 + total_plans * 15) if verified_count else 10,
        "confidence": 90 if verified_count else 40,
    }
    total = (
        parts["exposure"] * 35
        + parts["exploitability"] * 25
        + parts["impact"] * 20
        + parts["confidence"] * 20
    )
    return total / 100, parts


def refund_audit(order, result):
    if order.get("exploit_action") != "partial_refund" or "state" in order:
        return None
    kept = [item for item in order["items"] if item["sku"] != order["refund_sku"]]
    gross = sum(item["unit_price"] * item["quantity"] for item in order["items"])
    returned = gross - sum(item["unit_price"] * item["quantity"] for item in kept)
    paid = result["final_paid_cents"]
    refund = result["refund_cents"]
    allocated = _round_half_up(paid * returned, gross)
    recalculated = max(0, paid - _promotional_total(dict(order, items=kept))) if kept else paid
    if order["refund_policy"].get("cumulative"):
        recalculated = min(recalculated, paid, returned)
    gain = result["exploit_gain_cents"]
    loss = result["merchant_loss_cents"]
    return {
        "paid_cents": paid,
        "refund_cents": refund,
        "allocated_cents": allocated,
        "recalculated_cents": recalculated,
        "allocation_delta_cents": refund - allocated,
        "recalculation_delta_cents": refund - recalculated,
        "retained_cost_cents": sum(item["cost"] * item["quantity"] for item in kept),
        "merchant_net_cents": result["merchant_net_cents"],
        "merchant_loss_cents": loss,
        "high_risk": gain > 0 and loss > 0,
        "reason": (
            "退款超过分摊实付且形成会计亏损"
            if gain > 0 and loss > 0
            else "已复现退款差额，未形成会计亏损，转人工复核"
            if gain > 0
            else "未复现未扣回优惠导致的超额退款"
        ),
    }


def finding_title(result, fallback):
    if result.get("rounding_exceeded"):
        delta = result["final_paid_cents"] - result["reference_paid_cents"]
        direction = "多付" if delta > 0 else "少付"
        return f"舍入偏差，用户{direction} {abs(delta)} 分"
    return fallback
