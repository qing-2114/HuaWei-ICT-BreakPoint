from fastapi.testclient import TestClient

from breakpoint_api.main import app

client = TestClient(app)


def test_benchmark_endpoint_reports_all_section_7_2_metrics():
    response = client.get("/api/v1/chaos/benchmark")
    assert response.status_code == 200
    data = response.json()
    assert data["preset_count"] == 13
    metrics = data["metrics"]
    assert metrics["evidence_completeness_rate"] == 1.0
    assert metrics["verified_total"] >= 9
    assert metrics["reproduction_rate"] == round(
        metrics["verified_total"] / metrics["total_findings"], 4
    )
    assert metrics["patchable_total"] >= 9
    assert metrics["regression_passed_count"] >= 8
    assert metrics["min_ux_preservation_score"] >= 0.8
    assert metrics["reproducibility_verified"] is True
    by_id = {row["id"]: row for row in data["cases"]}
    assert by_id["promo-demo-001"]["retest_status"] == "passed"
    assert by_id["promo-cumulative-returns"]["rounds_used"] == 2
    assert by_id["promo-cumulative-returns"]["retest_status"] == "passed"
    assert by_id["promo-cost-6400"]["error_code"] == "MAX_RETRY_EXCEEDED"
    assert by_id["promo-user-limit-missing"]["attack_status"] == "needs_review"
    assert by_id["promo-injection-blocked"]["error_code"] == "NO_PROMO_RULE"
