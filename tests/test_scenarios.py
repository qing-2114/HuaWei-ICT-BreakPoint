import os
from unittest.mock import patch

import pytest

from agentarts.workflow.offline_runner import main_input, run
from breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch
from breakpoint_mcp.scenarios import MISSING_EVIDENCE, missing_state, validate_state
from breakpoint_mcp.server import mcp
from breakpoint_mcp.server import run as run_mcp_server


def make_payload(raw_rule_text, synthetic_state=None, cost_ratio_bps=6000):
    payload = main_input()
    payload["scenario_id"] = "promo-coverage-test"
    payload["request"]["raw_rule_text"] = raw_rule_text
    payload["request"]["business_params"]["cost_ratio_bps"] = cost_ratio_bps
    if synthetic_state is not None:
        payload["synthetic_state"] = synthetic_state
    return payload


@pytest.mark.parametrize(
    ("raw_text", "action", "violation_state", "normal_state", "expected_missing"),
    [
        (
            "满300减50；会员88折；每人限领1张优惠券。",
            "claim",
            {"used": 1, "limit": 1, "window_days": 7, "enforced": False},
            {"used": 0, "limit": 1, "window_days": 7, "enforced": False},
            "USER_HISTORY",
        ),
        (
            "满300减50；会员88折；每位用户限购5件。",
            "user",
            {"used": 1, "limit": 5, "window_days": 7, "enforced": False},
            {"used": 0, "limit": 5, "window_days": 7, "enforced": False},
            "USER_HISTORY",
        ),
        (
            "满300减50；会员88折；活动预算上限500000元。",
            "budget",
            {
                "capacity": 50000000,
                "used": 49999000,
                "reserved": 500,
                "release": 0,
                "enforced": False,
            },
            {"capacity": 50000000, "used": 0, "reserved": 0, "release": 0, "enforced": False},
            "BUDGET_USAGE",
        ),
        (
            "满300减50；会员88折；活动库存限量。",
            "stock",
            {"capacity": 3, "used": 2, "reserved": 1, "release": 0, "enforced": False},
            {"capacity": 100, "used": 1, "reserved": 0, "release": 0, "enforced": False},
            "STOCK_STATE",
        ),
        (
            "满300减50；会员88折；仅限新客参与资格。",
            "eligibility",
            {"eligible": False, "in_scope": True, "enforced": False},
            {"eligible": True, "in_scope": True, "enforced": False},
            "ELIGIBILITY_STATE",
        ),
        (
            "满300减50；会员88折；满350送赠品。",
            "gift",
            {
                "issued": True,
                "returned": False,
                "value_cents": 3000,
                "threshold": 35000,
                "enforced": False,
            },
            {
                "issued": True,
                "returned": True,
                "value_cents": 3000,
                "threshold": 35000,
                "enforced": False,
            },
            "GIFT_STATE",
        ),
        (
            "满300减50；会员88折；先满减后会员顺序对照。",
            "order",
            {"order": ["R2", "R1"], "enforced": False},
            {"order": ["R1", "R2"], "enforced": False},
            "MISSING_ORDER",
        ),
        (
            "满300减50；优惠券40元；优惠券30元；多券互斥。",
            "exclusive",
            {"order": ["R1", "R2", "R3"], "enforced": False},
            {"order": ["R1", "R2", "R3"], "enforced": True},
            "MISSING_EXCLUSIVE",
        ),
    ],
)
def test_stateful_attack_categories_three_modes(
    raw_text, action, violation_state, normal_state, expected_missing
):
    missing_report = run(make_payload(raw_text, {action: {}}))
    assert missing_report["status"] == "needs_review"
    assert missing_report["vulnerabilities"] == []
    assert any(c["missing_evidence_code"] == expected_missing for c in missing_report["candidates"])

    normal_report = run(make_payload(raw_text, {action: normal_state}))
    assert normal_report["vulnerabilities"] == []
    assert normal_report["status"] == "needs_review"

    violation_report = run(make_payload(raw_text, {action: violation_state}))
    assert violation_report["status"] == "completed"
    assert violation_report["retest_status"] == "passed"
    assert len(violation_report["vulnerabilities"]) == 1
    assert violation_report["verification"]["patch_effective"] is True
    assert violation_report["verification"]["ux_preservation_score"] >= 0.8
    assert violation_report["max_loss_before_cents"] > 0
    assert violation_report["max_loss_after_cents"] == 0


def test_reverse_order_先会员后满减_executes_and_patches():
    report = run(
        make_payload(
            "满300减50；会员88折；先会员后满减顺序对照。",
            {"order": {"enforced": False}},
        )
    )
    assert report["attack_plans"][0]["missing_evidence_code"] == "READY"
    assert report["simulations"][0]["result"]["valid"] is True
    assert report["simulations"][0]["result"]["calculation_trace"]


def test_cumulative_multi_batch_returns_two_round_closure():
    payload = make_payload(
        "满300减50；会员88折；直播券40元；支持多次退货。",
        {"returns": {"sku": "filler", "quantities": [2, 2], "enforced": False}},
    )
    payload["request"]["business_params"]["average_order_value_cents"] = 25000
    report = run(payload)
    assert report["status"] == "completed"
    assert report["retest_status"] == "passed"
    assert len(report["rounds"]) == 2
    assert report["rounds"][0]["version"] == "v2"
    assert report["rounds"][1]["version"] == "v3"
    assert report["rounds"][1]["patches"][0]["operation"] == "cumulative"
    assert report["verification"]["ux_preservation_score"] >= 0.8


def test_return_ratios_bps_valid_and_fractional_rejected():
    base = {
        "currency": "CNY",
        "items": [
            {"sku": "main", "unit_price": 30000, "quantity": 1, "cost": 18000},
            {"sku": "filler", "unit_price": 2500, "quantity": 4, "cost": 1500},
        ],
        "promotion_rules": [
            {"rule_id": "R1", "type": "threshold_off", "threshold": 30000, "discount": 5000},
            {"rule_id": "R2", "type": "member_rate", "rate_bps": 8800},
        ],
        "exploit_action": "returns",
        "state": {"sku": "filler", "ratios_bps": [5000, 5000], "enforced": False},
    }
    res = simulate_promo_exploit(base)
    assert res["valid"] is True
    assert res["exploit_gain_cents"] > 0
    assert len(res["ledger"]) == 2

    bad = dict(base, state={"sku": "filler", "ratios_bps": [3333], "enforced": False})
    with pytest.raises(ValueError, match="whole number"):
        simulate_promo_exploit(bad)

    over_100 = dict(base, state={"sku": "filler", "ratios_bps": [6000, 5000], "enforced": False})
    with pytest.raises(ValueError, match="exceed"):
        simulate_promo_exploit(over_100)

    from agentarts.workflow.coverage import normal_pairs

    patched = dict(base, state={"sku": "filler", "ratios_bps": [5000, 5000], "enforced": True})
    pairs = normal_pairs(base, patched)
    assert len(pairs) == 5
    for pair in pairs:
        st = pair["before"]["state"]
        assert not ("quantities" in st and "ratios_bps" in st)
        assert simulate_promo_exploit(pair["before"])["valid"] is True
        assert simulate_promo_exploit(pair["after"])["valid"] is True


def test_boundary_constraints_distinguish_allowed_violation_and_unspecified():
    base = {
        "currency": "CNY",
        "items": [{"sku": "main", "unit_price": 4000, "quantity": 1, "cost": 2400}],
        "promotion_rules": [
            {"rule_id": "R1", "type": "coupon", "amount": 4000, "stackable": True},
        ],
        "exploit_action": "boundary",
    }
    unspecified = simulate_promo_exploit(dict(base, state={"enforced": False}))
    assert unspecified["final_paid_cents"] == 0
    assert unspecified["exploit_gain_cents"] == 0
    assert unspecified["rule_violation"] is False
    assert unspecified["violation_reason"] == "UNSPECIFIED_BOUNDARY"

    floor_bad = simulate_promo_exploit(dict(base, state={"min_paid_cents": 100, "enforced": False}))
    assert floor_bad["final_paid_cents"] == 0
    assert floor_bad["exploit_gain_cents"] == 100
    assert floor_bad["rule_violation"] is True
    assert floor_bad["violation_reason"] == "MIN_PAID_VIOLATED"

    floor_fixed = simulate_promo_exploit(
        dict(base, state={"min_paid_cents": 100, "enforced": True})
    )
    assert floor_fixed["final_paid_cents"] == 100
    assert floor_fixed["exploit_gain_cents"] == 0
    assert floor_fixed["rule_violation"] is False
    assert floor_fixed["violation_reason"] is None

    profit_bad = simulate_promo_exploit(
        dict(base, state={"allow_negative_profit": False, "enforced": False})
    )
    assert profit_bad["exploit_gain_cents"] == 2400
    assert profit_bad["rule_violation"] is True
    assert profit_bad["violation_reason"] == "NEGATIVE_PROFIT_VIOLATED"

    profit_fixed = simulate_promo_exploit(
        dict(base, state={"allow_negative_profit": False, "enforced": True})
    )
    assert profit_fixed["final_paid_cents"] == 2400
    assert profit_fixed["merchant_loss_cents"] == 0
    assert profit_fixed["exploit_gain_cents"] == 0
    assert profit_fixed["rule_violation"] is False

    rounding_bad = simulate_promo_exploit(
        {
            "currency": "CNY",
            "items": [{"sku": "main", "unit_price": 33333, "quantity": 1, "cost": 20000}],
            "promotion_rules": [
                {"rule_id": "R1", "type": "member_rate", "rate_bps": 8750},
                {"rule_id": "R2", "type": "member_rate", "rate_bps": 8750},
            ],
            "exploit_action": "boundary",
            "state": {"max_rounding_delta_cents": 0, "enforced": False},
        }
    )
    assert rounding_bad["rounding_delta_cents"] != 0
    assert rounding_bad["rule_violation"] is True
    assert rounding_bad["violation_reason"] == "ROUNDING_DELTA_EXCEEDED"
    assert rounding_bad["exploit_gain_cents"] == abs(rounding_bad["rounding_delta_cents"])


def test_boundary_zero_paid_and_rounding_delta():
    zero_paid = simulate_promo_exploit(
        {
            "currency": "CNY",
            "items": [{"sku": "main", "unit_price": 4000, "quantity": 1, "cost": 2400}],
            "promotion_rules": [
                {"rule_id": "R1", "type": "coupon", "amount": 5000, "stackable": True},
            ],
            "exploit_action": "boundary",
            "state": {"enforced": True},
        }
    )
    assert zero_paid["final_paid_cents"] == 0
    assert zero_paid["merchant_loss_cents"] == 2400

    rounding = simulate_promo_exploit(
        {
            "currency": "CNY",
            "items": [{"sku": "main", "unit_price": 33333, "quantity": 1, "cost": 20000}],
            "promotion_rules": [
                {"rule_id": "R1", "type": "member_rate", "rate_bps": 8750},
                {"rule_id": "R2", "type": "member_rate", "rate_bps": 8750},
            ],
            "exploit_action": "boundary",
            "state": {"enforced": True},
        }
    )
    assert isinstance(rounding["rounding_delta_cents"], int)
    assert rounding["calculation_trace"]

    threshold_report = run(
        make_payload("满300减50，核验舍入边界、零元与负收益；直播券40元；零实付校验。")
    )
    assert len(threshold_report["simulations"]) >= 4


def test_scenario_state_validation_edges():
    assert missing_state("returns", {"sku": "filler", "enforced": False}) == [
        "quantities_or_ratios_bps"
    ]
    assert MISSING_EVIDENCE["user"] == "USER_HISTORY"
    with pytest.raises(ValueError, match="release exceeds reservation"):
        validate_state(
            "budget",
            {"capacity": 100, "used": 10, "reserved": 5, "release": 6, "enforced": True},
        )
    with pytest.raises(ValueError, match="unissued gift"):
        validate_state(
            "gift",
            {
                "issued": False,
                "returned": True,
                "value_cents": 100,
                "threshold": 1000,
                "enforced": True,
            },
        )


def test_verify_rule_patch_rejects_mismatched_extended_scenarios():
    before = {
        "currency": "CNY",
        "items": [{"sku": "main", "unit_price": 30000, "quantity": 1, "cost": 18000}],
        "promotion_rules": [
            {"rule_id": "R1", "type": "threshold_off", "threshold": 30000, "discount": 5000},
        ],
        "exploit_action": "user",
        "state": {"used": 1, "limit": 1, "window_days": 7, "enforced": False},
    }
    tampered = dict(before, state={"used": 0, "limit": 1, "window_days": 7, "enforced": True})
    with pytest.raises(ValueError, match="patch changed original scenario"):
        verify_rule_patch(
            {
                "attack_before": before,
                "attack_after": tampered,
                "normal_user_scenarios": [{"before": before, "after": tampered}],
            }
        )


def test_mcp_server_streamable_http_and_invalid_transport():
    with (
        patch.dict(
            os.environ,
            {
                "BREAKPOINT_MCP_TRANSPORT": "streamable-http",
                "BREAKPOINT_MCP_HOST": "0.0.0.0",
                "BREAKPOINT_MCP_PORT": "8099",
            },
            clear=False,
        ),
        patch.object(mcp, "run") as mock_run,
    ):
        run_mcp_server()
        mock_run.assert_called_once_with(transport="streamable-http")
        assert mcp.settings.host == "0.0.0.0"
        assert mcp.settings.port == 8099

    with (
        patch.dict(os.environ, {"BREAKPOINT_MCP_TRANSPORT": "invalid"}, clear=False),
        pytest.raises(ValueError, match="stdio or streamable-http"),
    ):
        run_mcp_server()


@pytest.mark.parametrize(
    "gross,rate,charged,reference", [(30003, 8800, 23235, 23234), (33333, 8750, 25520, 25521)]
)
def test_signed_final_rounding_and_independent_residual(gross, rate, charged, reference):
    before = {
        "currency": "CNY",
        "items": [{"sku": "main", "quantity": 1, "unit_price": gross, "cost": 18000}],
        "promotion_rules": [
            {"rule_id": rid, "type": "member_rate", "rate_bps": rate} for rid in ("R1", "R2")
        ],
        "exploit_action": "boundary",
        "state": {"enforced": False, "max_rounding_delta_cents": 0},
    }
    after = dict(before, state=dict(before["state"], enforced=True))
    raw = simulate_promo_exploit(before)
    fixed = simulate_promo_exploit(after)
    assert raw["final_paid_cents"] == charged
    assert raw["reference_paid_cents"] == fixed["final_paid_cents"] == reference
    assert raw["rounding_delta_cents"] == charged - reference
    assert raw["exploit_gain_cents"] == max(0, reference - charged)
    assert raw["rule_violation"] and raw["rounding_exceeded"]
    assert fixed["rounding_delta_cents"] == 0 and not fixed["rule_violation"]
    allowed = simulate_promo_exploit(
        dict(before, state=dict(before["state"], max_rounding_delta_cents=1))
    )
    assert not allowed["rounding_exceeded"] and not allowed["rule_violation"]
    assert allowed["exploit_gain_cents"] == 0
    args = {
        "attack_before": before,
        "attack_after": after,
        "normal_user_scenarios": [{"before": before, "after": before}],
    }
    assert verify_rule_patch(args)["retest_passed"]
    forged = dict(raw, rule_violation=False, rounding_exceeded=False, exploit_gain_cents=0)
    with patch("breakpoint_mcp.promo.simulate_promo_exploit", side_effect=[raw, forged, raw, raw]):
        result = verify_rule_patch(args)
    assert not result["patch_effective"] and result["remaining_attack_paths"] == ["boundary"]


@pytest.mark.parametrize("ratios", [[5000, 5000], [3333], [6000, 5000]])
def test_ratio_batch_report(ratios):
    payload = make_payload(
        "满300减50；会员88折；直播券40元；支持多次退货。",
        {"returns": {"sku": "filler", "ratios_bps": ratios, "enforced": False}},
    )
    payload["request"]["business_params"]["average_order_value_cents"] = 25000
    report = run(payload)
    if ratios == [5000, 5000]:
        assert [x["quantity"] for x in report["simulations"][0]["result"]["ledger"]] == [2, 2]
        assert report["retest_status"] == "passed"
    else:
        assert report["status"] == "failed" and report["error"]["code"] == "INVALID_INPUT"
        assert report["error"]["plan_id"] == "returns_R4"
        assert "ratios_bps" in report["error"]["message"]
        assert not report.get("rounds")


def test_boundary_probes_and_missing_history():
    missing = run(make_payload("满300减50；每位用户限用一次。"))
    assert missing["status"] == "needs_review"
    assert any(c["missing_evidence_code"] == "USER_HISTORY" for c in missing["candidates"])
    report = run(
        make_payload("满300减50；优惠券40元；零实付边界。", {"boundary": {"enforced": False}})
    )
    probes = {x["plan_id"]: x["result"] for x in report["simulations"]}
    assert [probes[f"boundary_R3_{n}"]["final_paid_cents"] for n in (29999, 30000, 30001)] == [
        25999,
        21000,
        21001,
    ]
    assert probes["boundary_R3_4000"]["violation_reason"] == "UNSPECIFIED_BOUNDARY"
    assert not report["vulnerabilities"]
