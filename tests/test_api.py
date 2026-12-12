import json
from pathlib import Path

from fastapi.testclient import TestClient

from breakpoint_api.main import app
from breakpoint_mcp.server import mcp

client = TestClient(app)


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_mcp_tool_names_match_contract():
    assert {tool.name for tool in mcp._tool_manager.list_tools()} == {
        "simulate_promo_exploit",
        "estimate_financial_exposure",
        "verify_rule_patch",
        "calculate_risk_metrics",
    }


def test_attack_exposes_only_reproduced_positive_gain(monkeypatch):
    monkeypatch.setattr(
        "breakpoint_api.main.simulate_promo_exploit",
        lambda payload: {"valid": True, "exploit_gain_cents": 12},
    )
    response = client.post(
        "/v1/attacks", json={"scenario_id": "demo-1", "rule_version": "v1", "calculation": {}}
    )
    assert response.status_code == 200
    assert response.json()["evidence_status"] == "verified"
    assert response.json()["result"]["exploit_gain_cents"] == 12


def test_non_reproduced_attack_is_not_verified(monkeypatch):
    monkeypatch.setattr(
        "breakpoint_api.main.simulate_promo_exploit",
        lambda payload: {"valid": True, "exploit_gain_cents": 0},
    )
    response = client.post(
        "/v1/attacks", json={"scenario_id": "demo-1", "rule_version": "v1", "calculation": {}}
    )
    assert response.status_code == 200
    assert response.json()["evidence_status"] == "not_reproduced"


def test_fixed_attack_and_retest_examples_run_through_api():
    attack_case = json.loads(Path("examples/main_case.json").read_text(encoding="utf-8-sig"))
    retest_case = json.loads(Path("examples/retest_case.json").read_text(encoding="utf-8-sig"))
    attack_response = client.post("/v1/attacks", json=attack_case)
    retest_response = client.post("/v1/retests", json=retest_case)
    assert attack_response.status_code == 200
    assert attack_response.json()["result"]["final_paid_cents"] == 26800
    assert retest_response.status_code == 200
    assert retest_response.json()["status"] == "completed"
    assert retest_response.json()["result"]["patch_effective"] is True
    assert retest_response.json()["result"]["ux_preservation_score"] == 0.8
    assert retest_response.json()["result"]["ux_threshold"] == 0.8
    assert retest_response.json()["result"]["normal_user_scenarios_total"] == 5


def test_attack_invalid_payload_has_stable_error(monkeypatch):
    def fail(payload):
        raise ValueError("invalid")

    monkeypatch.setattr("breakpoint_api.main.simulate_promo_exploit", fail)
    response = client.post(
        "/v1/attacks", json={"scenario_id": "demo-1", "rule_version": "v1", "calculation": {}}
    )
    assert response.status_code == 422
    assert response.json()["detail"] == {"code": "INVALID_INPUT", "message": "invalid"}


def test_attack_rejects_unknown_fields():
    response = client.post(
        "/v1/attacks",
        json={"scenario_id": "demo-1", "rule_version": "v1", "calculation": {}, "secret": "x"},
    )
    assert response.status_code == 422


def test_retest_never_reports_failed_patch_as_pass(monkeypatch):
    monkeypatch.setattr(
        "breakpoint_api.main.verify_rule_patch",
        lambda payload: {"patch_effective": False, "retest_passed": False},
    )
    response = client.post(
        "/v1/retests",
        json={
            "scenario_id": "demo-1",
            "original_rule_version": "v1",
            "patched_rule_version": "v2",
            "verification": {},
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "needs_review"


def test_retest_below_ux_threshold_needs_review(monkeypatch):
    monkeypatch.setattr(
        "breakpoint_api.main.verify_rule_patch",
        lambda payload: {"patch_effective": True, "retest_passed": False},
    )
    response = client.post(
        "/v1/retests",
        json={
            "scenario_id": "demo-1",
            "original_rule_version": "v1",
            "patched_rule_version": "v2",
            "verification": {},
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "needs_review"


def test_retest_rejects_invalid_payload(monkeypatch):
    def fail(payload):
        raise ValueError("invalid")

    monkeypatch.setattr("breakpoint_api.main.verify_rule_patch", fail)
    response = client.post(
        "/v1/retests",
        json={
            "scenario_id": "demo-1",
            "original_rule_version": "v1",
            "patched_rule_version": "v2",
            "verification": {},
        },
    )
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "INVALID_INPUT"
