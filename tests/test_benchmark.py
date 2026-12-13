from copy import deepcopy

from fastapi.testclient import TestClient

from breakpoint_api.benchmark import verify_evidence_records
from breakpoint_api.main import app
from breakpoint_api.orchestrator import ChaosOrchestrator

client = TestClient(app)


def test_benchmark_endpoint_reports_all_section_7_2_metrics():
    response = client.get("/api/v1/chaos/benchmark")
    assert response.status_code == 200
    data = response.json()
    assert data["preset_count"] == 15
    metrics = data["metrics"]
    assert metrics["evidence_completeness_rate"] == 1.0
    assert metrics["evidence_recalc_match_rate"] == 1.0
    assert metrics["evidence_recalc_match_count"] == metrics["verified_total"]
    assert metrics["verified_total"] >= 15
    assert metrics["reproduction_rate"] == round(
        metrics["verified_total"] / metrics["total_findings"], 4
    )
    assert metrics["patchable_total"] >= 11
    assert metrics["regression_passed_count"] >= 10
    assert metrics["min_ux_preservation_score"] >= 0.8
    assert metrics["reproducibility_verified"] is True
    by_id = {row["id"]: row for row in data["cases"]}
    assert by_id["promo-demo-001"]["retest_status"] == "passed"
    assert by_id["promo-cumulative-returns"]["rounds_used"] == 2
    assert by_id["promo-cumulative-returns"]["retest_status"] == "passed"
    assert by_id["promo-mixed-check"]["verified_count"] == 2
    assert by_id["promo-mixed-check"]["retest_status"] == "passed"
    assert by_id["promo-boundary-floor"]["verified_count"] >= 1
    assert by_id["promo-boundary-floor"]["retest_status"] == "passed"
    assert by_id["promo-cost-6400"]["error_code"] == "MAX_RETRY_EXCEEDED"
    assert by_id["promo-user-limit-missing"]["attack_status"] == "needs_review"
    assert by_id["promo-injection-blocked"]["error_code"] == "NO_PROMO_RULE"


def test_verify_evidence_records_catches_all_four_tamper_modes():
    empty = verify_evidence_records([])
    assert empty["completeness_rate"] is None
    assert empty["recalc_match_rate"] is None

    runner = ChaosOrchestrator()
    attack = runner.run_attack(
        {
            "scenario_id": "tamper-mixed",
            "scenario_type": "ecommerce_promo",
            "raw_rule_text": "满300减50；会员88折；每位用户限购5件；活动库存限量。",
            "business_params": {
                "average_order_value_cents": 30000,
                "cost_ratio_bps": 6000,
                "expected_orders": 10000,
                "budget_cap_cents": 50000000,
            },
            "random_seed": 20261212,
            "synthetic_state": {
                "user": {"used": 1, "limit": 5, "window_days": 7, "enforced": False},
                "stock": {"capacity": 3, "used": 2, "reserved": 1, "release": 0, "enforced": False},
            },
        },
        caller_scope="tamper-check",
    )
    vulns = attack["vulnerabilities"]
    baseline = verify_evidence_records(vulns)
    assert baseline["completeness_rate"] == 1.0
    assert baseline["recalc_match_rate"] == 1.0

    missing_input = deepcopy(vulns)
    missing_input[0]["proof"]["input"] = None
    res_missing = verify_evidence_records(missing_input)
    assert res_missing["completeness_rate"] == 0.5
    assert res_missing["recalc_match_rate"] == 0.5
    assert res_missing["failures"][0]["reason"] == "MISSING:proof.input"

    std = runner.run_attack(
        {
            "scenario_id": "tamper-std",
            "scenario_type": "ecommerce_promo",
            "raw_rule_text": "满300减50；会员88折；可叠加直播券；支持部分退货。",
            "business_params": {
                "average_order_value_cents": 30000,
                "cost_ratio_bps": 6000,
                "expected_orders": 10000,
                "budget_cap_cents": 50000000,
            },
            "random_seed": 20261212,
        },
        caller_scope="tamper-std",
    )
    swapped = [deepcopy(vulns[0]), deepcopy(std["vulnerabilities"][0])]
    swapped[0]["proof"]["output"], swapped[1]["proof"]["output"] = (
        swapped[1]["proof"]["output"],
        swapped[0]["proof"]["output"],
    )
    res_swap = verify_evidence_records(swapped)
    assert res_swap["completeness_rate"] == 1.0
    assert res_swap["recalc_match_rate"] == 0.0

    one_cent = deepcopy(vulns)
    one_cent[0]["proof"]["output"]["exploit_gain_cents"] += 1
    res_cent = verify_evidence_records(one_cent)
    assert res_cent["completeness_rate"] == 1.0
    assert res_cent["recalc_match_rate"] == 0.5
    assert "RECALC_MISMATCH" in res_cent["failures"][0]["reason"]

    bad_rule = deepcopy(vulns)
    bad_rule[0]["rule_id"] = "R99"
    res_rule = verify_evidence_records(bad_rule)
    assert res_rule["completeness_rate"] == 1.0
    assert res_rule["recalc_match_rate"] == 0.5
    assert res_rule["failures"][0]["reason"] == "RULE_ID_MISMATCH"
