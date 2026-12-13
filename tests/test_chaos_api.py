import json
import os
import time
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from breakpoint_api.agentarts_client import (
    AgentArtsClientError,
    invoke_workflow,
    parse_sse_events,
    runtime_status,
)
from breakpoint_api.main import app

client = TestClient(app)

MAIN_ATTACK = {
    "scenario_type": "ecommerce_promo",
    "raw_rule_text": "满300减50；会员88折；可叠加直播券；支持部分退货。",
    "business_params": {
        "average_order_value_cents": 30000,
        "cost_ratio_bps": 6000,
        "expected_orders": 10000,
        "budget_cap_cents": 50000000,
    },
    "random_seed": 20261212,
}


def test_ping_health_presets_and_runtime_status():
    assert client.get("/ping").json() == {"status": "healthy"}
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    presets_res = client.get("/api/v1/chaos/presets")
    assert presets_res.status_code == 200
    presets = presets_res.json()["presets"]
    assert len(presets) >= 12
    ids = {p["id"] for p in presets}
    assert {
        "promo-demo-001",
        "promo-order-swap",
        "promo-exclusive-coupons",
        "promo-cumulative-returns",
        "promo-gift-unreturned",
        "promo-user-limit-violation",
        "promo-user-limit-missing",
        "promo-budget-exhausted",
        "promo-stock-bypass",
        "promo-eligibility-bypass",
        "promo-boundary-zero-pay",
        "promo-cost-6400",
        "promo-injection-blocked",
    } <= ids

    status = client.get("/api/v1/chaos/runtime/status").json()
    assert status["local_mcp"]["ready"] is True
    assert "Bearer" not in json.dumps(status)


def test_chaos_attack_retest_main_case_and_caller_isolation():
    attack_res = client.post(
        "/api/v1/chaos/attack",
        json=MAIN_ATTACK,
        headers={"X-Caller-Scope": "scope-a"},
    )
    assert attack_res.status_code == 200
    attack = attack_res.json()
    assert attack["status"] == "completed"
    assert attack["source"] == "LOCAL_REAL_MCP"
    assert attack["can_retest"] is True
    assert len(attack["vulnerabilities"]) == 1
    assert attack["max_loss_before_cents"] == 8764800
    assert len(attack["hourly_loss_curve_before"]) == 24
    assert len(attack["stage_statuses"]) == 5

    isolated = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": attack["scenario_id"],
            "original_rule_version": "v1",
            "patches": attack["blue_patches"],
            "random_seed": 20261212,
        },
        headers={"X-Caller-Scope": "scope-b"},
    )
    assert isolated.status_code == 404

    bad_seed = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": attack["scenario_id"],
            "original_rule_version": "v1",
            "patches": attack["blue_patches"],
            "random_seed": 1,
        },
        headers={"X-Caller-Scope": "scope-a"},
    )
    assert bad_seed.status_code == 422

    destructive = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": attack["scenario_id"],
            "original_rule_version": "v1",
            "patches": [{"target_rule_id": "R4", "after_text": "取消全部优惠并禁止退货"}],
            "random_seed": 20261212,
        },
        headers={"X-Caller-Scope": "scope-a"},
    )
    assert destructive.status_code == 422
    assert destructive.json()["detail"]["code"] == "INVALID_PATCH"

    retest_body = {
        "scenario_id": attack["scenario_id"],
        "original_rule_version": "v1",
        "patches": attack["blue_patches"],
        "random_seed": 20261212,
        "idempotency_key": "idem-main-1",
    }
    retest_res = client.post(
        "/api/v1/chaos/retest",
        json=retest_body,
        headers={"X-Caller-Scope": "scope-a"},
    )
    assert retest_res.status_code == 200
    retest = retest_res.json()
    assert retest["status"] == "completed"
    assert retest["retest_status"] == "passed"
    assert retest["rule_version"] == "v2"
    assert retest["max_loss_after_cents"] == 0
    assert retest["ux_preservation_score"] == 0.8
    assert retest["exposure_reduction_bps"] == 10000
    assert len(retest["hourly_loss_curve_after"]) == 24

    replay = client.post(
        "/api/v1/chaos/retest",
        json=retest_body,
        headers={"X-Caller-Scope": "scope-a"},
    )
    assert replay.status_code == 200
    assert replay.json() == retest


def test_chaos_two_round_cumulative_returns_and_cost_6400_exhausted():
    cumulative_attack = client.post(
        "/api/v1/chaos/attack",
        json={
            "scenario_type": "ecommerce_promo",
            "raw_rule_text": "满300减50；会员88折；直播券40元；支持多次退货。",
            "business_params": {
                "average_order_value_cents": 25000,
                "cost_ratio_bps": 6000,
                "expected_orders": 10000,
                "budget_cap_cents": 50000000,
            },
            "random_seed": 20261212,
            "synthetic_state": {
                "returns": {"sku": "filler", "quantities": [2, 2], "enforced": False}
            },
        },
        headers={"X-Caller-Scope": "cum-scope"},
    ).json()
    assert cumulative_attack["can_retest"] is True

    round1 = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": cumulative_attack["scenario_id"],
            "original_rule_version": "v1",
            "patches": cumulative_attack["blue_patches"],
            "random_seed": 20261212,
            "idempotency_key": "r1",
        },
        headers={"X-Caller-Scope": "cum-scope"},
    ).json()
    assert round1["status"] == "needs_review"
    assert round1["retest_status"] == "failed"
    assert round1["can_retry"] is True
    assert round1["rule_version"] == "v2"

    round2 = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": cumulative_attack["scenario_id"],
            "original_rule_version": "v1",
            "patches": round1["next_patches"],
            "random_seed": 20261212,
            "idempotency_key": "r2",
        },
        headers={"X-Caller-Scope": "cum-scope"},
    ).json()
    assert round2["status"] == "completed"
    assert round2["retest_status"] == "passed"
    assert round2["rule_version"] == "v3"
    assert round2["max_loss_after_cents"] == 0

    over_cap = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": cumulative_attack["scenario_id"],
            "original_rule_version": "v1",
            "patches": round2["blue_patches"],
            "random_seed": 20261212,
            "idempotency_key": "r3",
        },
        headers={"X-Caller-Scope": "cum-scope"},
    )
    assert over_cap.status_code == 409

    cost6400 = dict(MAIN_ATTACK)
    cost6400["business_params"] = dict(MAIN_ATTACK["business_params"], cost_ratio_bps=6400)
    atk6400 = client.post(
        "/api/v1/chaos/attack",
        json=cost6400,
        headers={"X-Caller-Scope": "c6400"},
    ).json()
    r1 = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": atk6400["scenario_id"],
            "original_rule_version": "v1",
            "patches": atk6400["blue_patches"],
            "random_seed": 20261212,
            "idempotency_key": "c6400-1",
        },
        headers={"X-Caller-Scope": "c6400"},
    ).json()
    assert r1["can_retry"] is True
    r2 = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": atk6400["scenario_id"],
            "original_rule_version": "v1",
            "patches": r1["next_patches"],
            "random_seed": 20261212,
            "idempotency_key": "c6400-2",
        },
        headers={"X-Caller-Scope": "c6400"},
    ).json()
    assert r2["status"] == "needs_review"
    assert r2["error"]["code"] == "MAX_RETRY_EXCEEDED"
    assert r2["can_retry"] is False


def test_async_jobs_attack_and_retest():
    submitted = client.post(
        "/api/v1/chaos/jobs/attack",
        json=MAIN_ATTACK,
        headers={"X-Caller-Scope": "job-scope"},
    )
    assert submitted.status_code == 200
    job_id = submitted.json()["job_id"]
    final_job = None
    for _ in range(50):
        poll = client.get(
            f"/api/v1/chaos/jobs/{job_id}",
            headers={"X-Caller-Scope": "job-scope"},
        ).json()
        if poll["job_status"] in ("completed", "failed"):
            final_job = poll
            break
        time.sleep(0.05)
    assert final_job is not None
    assert final_job["job_status"] == "completed"
    assert final_job["result"]["status"] == "completed"
    assert (
        client.get(
            f"/api/v1/chaos/jobs/{job_id}",
            headers={"X-Caller-Scope": "other-scope"},
        ).status_code
        == 404
    )


def test_invocations_agentarts_runtime_json_and_sse():
    json_res = client.post(
        "/invocations",
        json={"inputs": {"query": "满300减50；会员88折；可叠加直播券；支持部分退货。"}},
    )
    assert json_res.status_code == 200
    body = json_res.json()
    assert body["result"]["retest_status"] == "passed"
    parsed_content = json.loads(body["outputs"]["responseContent"])
    assert parsed_content["retest"]["max_loss_after_cents"] == 0

    sse_res = client.post(
        "/invocations",
        json={"query": "满300减50；会员88折；可叠加直播券；支持部分退货。", "stream": True},
    )
    assert sse_res.status_code == 200
    assert "text/event-stream" in sse_res.headers["content-type"]
    extracted = parse_sse_events(sse_res.text)
    assert extracted["retest_status"] == "passed"


def test_mcp_http_jsonrpc_and_auth():
    init = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    )
    assert init.status_code == 200
    assert init.json()["result"]["serverInfo"]["name"] == "breakpoint-chaos-mcp"

    listed = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    )
    tool_names = {t["name"] for t in listed.json()["result"]["tools"]}
    assert tool_names == {
        "simulate_promo_exploit",
        "estimate_financial_exposure",
        "verify_rule_patch",
        "calculate_risk_metrics",
    }

    called = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "calculate_risk_metrics",
                "arguments": {
                    "payload": {
                        "financial_exposure_score": 80,
                        "exploitability_score": 60,
                        "impact_scope_score": 50,
                        "evidence_confidence_score": 90,
                    }
                },
            },
        },
    )
    assert called.status_code == 200
    assert called.json()["result"]["isError"] is False
    assert called.json()["result"]["structuredContent"]["brs_score"] == 71.0

    with patch.dict(os.environ, {"BREAKPOINT_MCP_API_KEY": "secret-token-test"}, clear=False):
        denied = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        )
        assert denied.status_code == 401
        allowed = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
            headers={"Authorization": "Bearer secret-token-test"},
        )
        assert allowed.status_code == 200
        by_key = client.post(
            "/runtimes/breakpoint/invocations",
            json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
            headers={"X-Api-Key": "secret-token-test"},
        )
        assert by_key.status_code == 200
        assert len(by_key.json()["result"]["tools"]) == 4
        by_mcp = client.post(
            "/runtimes/breakpoint/mcp",
            json={"jsonrpc": "2.0", "id": 6, "method": "ping"},
            headers={"Authorization": "Bearer secret-token-test"},
        )
        assert by_mcp.status_code == 200
        assert client.get("/runtimes/breakpoint/ping").json()["status"] == "healthy"
        redir = client.get("/runtimes/breakpoint-web/invocations", follow_redirects=False)
        assert redir.status_code == 307
        assert redir.headers["location"] == "invocations/"
        sub_presets = client.get("/runtimes/breakpoint-web/invocations/api/v1/chaos/presets")
        assert sub_presets.status_code == 200
        assert len(sub_presets.json()["presets"]) == 15
        sub_health = client.get("/invocations/health")
        assert sub_health.status_code == 200
        assert sub_health.json()["status"] == "ok"


def test_agentarts_client_unconfigured_sse_auth_and_secret_redaction():
    with patch.dict(
        os.environ,
        {"AGENTARTS_RUNTIME_URL": "", "AGENTARTS_API_KEY": ""},
        clear=False,
    ):
        assert runtime_status()["configured"] is False
        res = client.post(
            "/api/v1/chaos/attack",
            json={**MAIN_ATTACK, "execution_mode": "agentarts_cloud"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "failed"
        assert data["error"]["code"] == "AGENTARTS_NOT_CONFIGURED"

    def make_client(handler):
        return httpx.Client(transport=httpx.MockTransport(handler))

    env = {
        "AGENTARTS_RUNTIME_URL": "https://agentarts.example.huaweicloud.com/v1/invocations",
        "AGENTARTS_API_KEY": "super-secret-key-xyz",
        "AGENTARTS_AUTH_TYPE": "api_key",
    }
    with patch.dict(os.environ, env, clear=False):
        assert runtime_status()["configured"] is True
        assert "super-secret-key-xyz" not in json.dumps(runtime_status())

        sse_ok = (
            'data: {"event":"node_started","data":{"node":"parser"}}\n\n'
            'data: {"event":"workflow_finished","data":{"status":{"code":1,"desc":"succeeded"},'
            '"outputs":{"responseContent":"{\\"status\\":\\"completed\\",\\"summary\\":\\"ok\\"}"}}}\n\n'
        )
        with make_client(
            lambda req: httpx.Response(
                200, text=sse_ok, headers={"content-type": "text/event-stream"}
            )
        ) as mock_http:
            assert invoke_workflow("test", client=mock_http) == {
                "status": "completed",
                "summary": "ok",
            }

        sse_waiting = (
            'data: {"event":"workflow_finished","data":{"status":{"code":1,"desc":"waiting"}}}\n\n'
        )
        with (
            make_client(
                lambda req: httpx.Response(
                    200, text=sse_waiting, headers={"content-type": "text/event-stream"}
                )
            ) as mock_http,
            pytest.raises(AgentArtsClientError) as err_wait,
        ):
            invoke_workflow("test", client=mock_http)
        assert err_wait.value.code == "INVALID_AGENTARTS_RESPONSE"

        with (
            make_client(lambda req: httpx.Response(401, text="unauthorized")) as mock_http,
            pytest.raises(AgentArtsClientError) as err_auth,
        ):
            invoke_workflow("test", client=mock_http)
        assert err_auth.value.code == "AGENTARTS_AUTH_ERROR"
        assert "super-secret-key-xyz" not in err_auth.value.message

        captured = {}

        def studio_handler(req):
            captured["url"] = str(req.url)
            captured["session"] = req.headers.get("x-hw-agentarts-session-id")
            sse_studio = (
                'data: {"event":"message","content":"{\\"status\\":\\"completed\\","}\n\n'
                'data: {"event":"message","content":"\\"summary\\":\\"studio-ok\\"}"}\n\n'
            )
            return httpx.Response(
                200, text=sse_studio, headers={"content-type": "text/event-stream"}
            )

        with (
            patch.dict(os.environ, {"AGENTARTS_WORKFLOW_VERSION": "1797094207562"}, clear=False),
            make_client(studio_handler) as mock_http,
        ):
            out = invoke_workflow("test", session_id="Promo_Demo_01", client=mock_http)
            assert out == {"status": "completed", "summary": "studio-ok"}
            assert "version=1797094207562" in captured["url"]
            assert captured["session"] == "promo-demo-01"


def test_live_http_agentarts_invokeruntime_sse_roundtrip():
    import socket
    import threading

    import uvicorn

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(50):
            try:
                if httpx.get(f"http://127.0.0.1:{port}/ping", timeout=1.0).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.05)

        env = {
            "AGENTARTS_RUNTIME_URL": f"http://127.0.0.1:{port}/invocations",
            "AGENTARTS_API_KEY": "live-e2e-runtime-token",
            "AGENTARTS_AUTH_TYPE": "api_key",
            "AGENTARTS_TIMEOUT_SECONDS": "30",
        }
        with patch.dict(os.environ, env, clear=False):
            status = client.get("/api/v1/chaos/runtime/status").json()
            assert status["agentarts"]["configured"] is True
            assert status["agentarts"]["endpoint_host"] == f"127.0.0.1:{port}"

            submitted = client.post(
                "/api/v1/chaos/jobs/attack",
                json={**MAIN_ATTACK, "execution_mode": "agentarts_cloud"},
                headers={"X-Caller-Scope": "live-cloud-scope"},
            ).json()
            final_job = None
            for _ in range(80):
                poll = client.get(
                    f"/api/v1/chaos/jobs/{submitted['job_id']}",
                    headers={"X-Caller-Scope": "live-cloud-scope"},
                ).json()
                if poll["job_status"] in ("completed", "failed"):
                    final_job = poll
                    break
                time.sleep(0.05)
            assert final_job is not None
            assert final_job["job_status"] == "completed"
            attack = final_job["result"]
            assert attack["source"] == "AGENTARTS_CLOUD"
            assert attack["status"] == "completed"
            assert attack["can_retest"] is True
            assert len(attack["vulnerabilities"]) == 1
            assert "live-e2e-runtime-token" not in json.dumps(attack)
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_p0_01_multi_vuln_plan_binding_conflict_and_ineffective_patch_rejection():
    mixed_attack = client.post(
        "/api/v1/chaos/attack",
        json={
            "scenario_id": "promo-mixed-check",
            "scenario_type": "ecommerce_promo",
            "raw_rule_text": "满300减50；会员88折；每位用户限购5件；活动库存限量。",
            "business_params": MAIN_ATTACK["business_params"],
            "random_seed": 20261212,
            "synthetic_state": {
                "user": {"used": 1, "limit": 5, "window_days": 7, "enforced": False},
                "stock": {"capacity": 3, "used": 2, "reserved": 1, "release": 0, "enforced": False},
            },
        },
        headers={"X-Caller-Scope": "mixed-scope"},
    ).json()
    assert mixed_attack["status"] == "completed"
    assert [v["plan_id"] for v in mixed_attack["vulnerabilities"]] == ["user_R3", "stock_R4"]
    assert all(v["evidence_complete"] for v in mixed_attack["vulnerabilities"])

    conflict = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": "promo-mixed-check",
            "original_rule_version": "v1",
            "patches": [
                {"target_rule_id": "R3", "after_text": "限购5件（核销前校验限额）"},
                {"target_rule_id": "R3", "after_text": "限购5件（按账号原子计数校验）"},
            ],
            "random_seed": 20261212,
        },
        headers={"X-Caller-Scope": "mixed-scope"},
    )
    assert conflict.status_code == 422
    assert conflict.json()["detail"]["code"] == "PATCH_CONFLICT"

    ineffective = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": "promo-mixed-check",
            "original_rule_version": "v1",
            "patches": [
                {
                    "plan_id": "user_R3",
                    "target_rule_id": "R3",
                    "after_text": "每位用户限购5件（仅记录日志，不拦截）",
                },
                mixed_attack["blue_patches"][1],
            ],
            "random_seed": 20261212,
            "idempotency_key": "mixed-ineff",
        },
        headers={"X-Caller-Scope": "mixed-scope"},
    ).json()
    assert ineffective["status"] == "needs_review"
    assert ineffective["retest_status"] == "failed"
    assert ineffective["patch_effective"] is False
    assert ineffective["max_loss_after_cents"] > 0
    assert [v["plan_id"] for v in ineffective["remaining_vulnerabilities"]] == ["user_R3"]

    fixed = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": "promo-mixed-check",
            "original_rule_version": "v1",
            "patches": ineffective["next_patches"],
            "random_seed": 20261212,
            "idempotency_key": "mixed-fixed",
        },
        headers={"X-Caller-Scope": "mixed-scope"},
    ).json()
    assert fixed["status"] == "completed"
    assert fixed["retest_status"] == "passed"
    assert fixed["max_loss_after_cents"] == 0

    client.post(
        "/api/v1/chaos/attack",
        json={**MAIN_ATTACK, "scenario_id": "promo-ineff-std"},
        headers={"X-Caller-Scope": "ineff-std"},
    )
    std_bad = client.post(
        "/api/v1/chaos/retest",
        json={
            "scenario_id": "promo-ineff-std",
            "original_rule_version": "v1",
            "patches": [
                {
                    "target_rule_id": "R4",
                    "after_text": "支持部分退货（仅记录日志，不扣回也不重算优惠）",
                }
            ],
            "random_seed": 20261212,
            "idempotency_key": "std-bad",
        },
        headers={"X-Caller-Scope": "ineff-std"},
    ).json()
    assert std_bad["status"] == "needs_review"
    assert std_bad["retest_status"] == "failed"
    assert std_bad["patch_effective"] is False
    assert std_bad["post_patch_loss_cents"] == 1200


def test_p0_02_and_p1_02_cloud_evidence_curves_and_modified_patch_guard():
    from agentarts.tests.test_cloud import SnapshotTests
    from breakpoint_api.orchestrator import ChaosOrchestrator
    from breakpoint_mcp.promo import simulate_promo_exploit

    SnapshotTests.setUpClass()
    cloud_payload = SnapshotTests().replay(
        json.dumps({"scenario_id": "cloud-v12", "rule_version": "v1", "request": MAIN_ATTACK})
    )

    def make_client(reply):
        return httpx.Client(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json=reply))
        )

    env = {
        "AGENTARTS_RUNTIME_URL": "https://agentarts.example.huaweicloud.com/v1/invocations",
        "AGENTARTS_API_KEY": "cloud-test-token",
    }
    runner = ChaosOrchestrator()
    with patch.dict(os.environ, env, clear=False), make_client(cloud_payload) as mock_http:
        attack = runner.run_attack(
            {**MAIN_ATTACK, "scenario_id": "cloud-v12", "execution_mode": "agentarts_cloud"},
            caller_scope="cloud-ok",
            cloud_client=mock_http,
        )
    assert attack["status"] == "completed"
    assert len(attack["hourly_loss_curve_before"]) == 24
    assert attack["hourly_loss_curve_before"][-1] == attack["max_loss_before_cents"]
    v = attack["vulnerabilities"][0]
    assert v["evidence_complete"] is True
    assert simulate_promo_exploit(v["proof"]["input"]) == v["proof"]["output"]

    replay = runner.run_retest(
        {
            "scenario_id": "cloud-v12",
            "original_rule_version": "v1",
            "patches": attack["blue_patches"],
            "random_seed": 20261212,
            "idempotency_key": "cloud-replay",
        },
        caller_scope="cloud-ok",
    )
    assert replay["retest_mode"] == "cloud_verified_replay"
    assert replay["retest_status"] == "passed"
    assert len(replay["hourly_loss_curve_after"]) == 24
    assert replay["hourly_loss_curve_after"][-1] == replay["max_loss_after_cents"]

    edited_bad = runner.run_retest(
        {
            "scenario_id": "cloud-v12",
            "original_rule_version": "v1",
            "patches": [
                {
                    "plan_id": v["plan_id"],
                    "target_rule_id": "R4",
                    "after_text": "支持部分退货（仅记录日志，不扣回也不重算）",
                }
            ],
            "random_seed": 20261212,
            "idempotency_key": "cloud-edit-bad",
        },
        caller_scope="cloud-ok",
    )
    assert edited_bad["retest_mode"] == "local_reverified_after_edit"
    assert edited_bad["status"] == "needs_review"
    assert edited_bad["retest_status"] == "failed"
    assert edited_bad["patch_effective"] is False

    legacy_cloud = {
        "scenario_id": "cloud-legacy",
        "rule_version": "v1",
        "patch_version": "v2",
        "status": "completed",
        "retest_status": "passed",
        "vulnerabilities": [
            {
                "plan_id": "promo_main_partial_refund",
                "rule_id": "R4",
                "evidence": {
                    "valid": True,
                    "merchant_loss_cents": 1200,
                    "exploit_gain_cents": 3300,
                },
            }
        ],
        "blue_patches": [
            {
                "plan_id": "promo_main_partial_refund",
                "target_rule_id": "R4",
                "before_text": "支持部分退货",
                "after_text": "支持部分退货（按保留商品重算优惠）",
            }
        ],
        "verification": {
            "patch_effective": True,
            "retest_passed": True,
            "ux_preservation_score": 0.8,
        },
        "max_loss_before_cents": 8764800,
        "max_loss_after_cents": 0,
    }
    with patch.dict(os.environ, env, clear=False), make_client(legacy_cloud) as mock_http:
        legacy_attack = runner.run_attack(
            {**MAIN_ATTACK, "scenario_id": "cloud-legacy", "execution_mode": "agentarts_cloud"},
            caller_scope="cloud-legacy",
            cloud_client=mock_http,
        )
    assert legacy_attack["vulnerabilities"][0]["evidence_complete"] is False
    assert "缺少复算输入" in legacy_attack["vulnerabilities"][0]["evidence_gaps"]
    assert legacy_attack["hourly_loss_curve_before"] is None

    legacy_modified = runner.run_retest(
        {
            "scenario_id": "cloud-legacy",
            "original_rule_version": "v1",
            "patches": [{"target_rule_id": "R4", "after_text": "支持部分退货（仅记录日志）"}],
            "random_seed": 20261212,
            "idempotency_key": "legacy-mod",
        },
        caller_scope="cloud-legacy",
    )
    assert legacy_modified["status"] == "needs_review"
    assert legacy_modified["retest_status"] == "failed"
    assert legacy_modified["error"]["code"] == "PATCH_MODIFIED_REQUIRES_RERUN"


@pytest.fixture(scope="module")
def canvas_cases():
    from agentarts.tests.test_cloud import SnapshotTests
    from breakpoint_api.presets import PRESETS

    SnapshotTests.setUpClass()
    cases = {}
    for preset in PRESETS:
        name = preset["id"]
        if name not in (
            "promo-demo-001",
            "promo-mixed-check",
            "promo-cost-6400",
            "promo-cumulative-returns",
        ):
            continue
        request = {k: preset[k] for k in MAIN_ATTACK}
        q = {"scenario_id": name, "rule_version": "v1", "request": request}
        if preset.get("synthetic_state"):
            q["synthetic_state"] = preset["synthetic_state"]
        body = {
            **request,
            "scenario_id": name,
            "synthetic_state": q.get("synthetic_state"),
            "execution_mode": "agentarts_cloud",
        }
        cases[name] = (body, SnapshotTests().replay(json.dumps(q)))
    return cases


def submit(action, body, scope, asynchronous):
    prefix = "/api/v1/chaos/"
    headers = {"X-Caller-Scope": scope}
    response = client.post(
        prefix + ("jobs/" if asynchronous else "") + action, json=body, headers=headers
    )
    if not asynchronous or not response.is_success:
        return response.status_code, response.json()
    for _ in range(400):
        job = client.get(prefix + "jobs/" + response.json()["job_id"], headers=headers).json()
        if job["job_status"] == "completed":
            return 200, job["result"]
        if job["job_status"] == "failed":
            return job["error"]["status_code"], {"detail": job["error"]}
        time.sleep(0.025)
    pytest.fail("job timeout")


def resubmit(a, key="first"):
    return {
        "scenario_id": a["scenario_id"],
        "original_rule_version": a["rule_version"],
        "attack_snapshot_id": a["attack_snapshot_id"],
        "patches": a["blue_patches"],
        "random_seed": a["random_seed"],
        "idempotency_key": key,
    }


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("cloud", [False, True])
def test_snapshot_replay_conflict_and_cap(canvas_cases, asynchronous, cloud):
    from concurrent.futures import ThreadPoolExecutor

    scope = f"snapshot-{asynchronous}-{cloud}"
    payload, raw = canvas_cases["promo-demo-001"]
    if not cloud:
        payload = dict(payload, execution_mode="local_mcp")

    def send(body):
        return submit("retest", body, scope, asynchronous)

    with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
        _, attack = submit("attack", payload, scope, asynchronous)
        original = resubmit(attack)
        with ThreadPoolExecutor(max_workers=3) as pool:
            responses = list(pool.map(send, [original] * 3))
        assert all(x == responses[0] for x in responses)
        code, first = responses[0]
        assert code == 200 and first["round_count"] == 1 and first["retest_status"] == "passed"
        for mutation in ({"after_text": "支持部分退货（仅记录日志）"}, {"plan_id": "stock_R4"}):
            code, err = send(dict(original, patches=[dict(original["patches"][0], **mutation)]))
            assert code == 409 and err["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
        assert send(dict(original, target_round=2))[0] == 409
        assert send(dict(original, idempotency_key="new-key", target_round=2))[0] == 409
        assert send(dict(original, random_seed=1))[0] == 409
        changed = dict(
            original,
            idempotency_key="changed",
            patches=[dict(original["patches"][0], after_text="支持部分退货（仅记录日志）")],
        )
        code, second = send(changed)
        assert code == 200 and second["round_count"] == 2 and second["retest_status"] == "failed"
        assert second["simulation_params"]["loss_per_order_cents"] == 3300
        assert second["max_loss_after_cents"] == 8764800
        assert second["exposure_reduction_rate"] == second["exposure_reduction_bps"] == 0
        assert send(original) == responses[0]
        assert send(dict(original, idempotency_key="third"))[0] == 409
        _, new = submit("attack", payload, scope, asynchronous)
        assert new["attack_snapshot_id"] != attack["attack_snapshot_id"]
        assert send(original)[0] == 409
        assert send(resubmit(new, "fresh"))[1]["round_count"] == 1


@pytest.mark.parametrize("cloud", [False, True])
def test_proposal_is_server_owned(canvas_cases, cloud):
    from breakpoint_api.orchestrator import ChaosOrchestrator

    payload, raw = canvas_cases["promo-demo-001"]
    if not cloud:
        payload = dict(payload, execution_mode="local_mcp")
    for text in (
        "支持部分退货，退款无需重算优惠。",
        "支持部分退货，是否需要重算优惠由运营另行决定。",
        "支持部分退货（仅记录日志）",
    ):
        runner = ChaosOrchestrator()
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            attack = runner.run_attack(payload)
        body = resubmit(attack)
        body["patches"][0].update(
            after_text=text,
            operation="recalculate_refund",
            parameters={"refund_policy": {"recalculate_or_claw_back_benefit": True}},
        )
        result = runner.run_retest(body)
        assert result["retest_status"] == "failed"
        assert result["post_patch_loss_cents"] == 1200
        row = result["rounds"][0]["results"][0]
        assert row["before"] == row["after"]
        assert row["patch"]["operation"] == "unchanged"


@pytest.mark.parametrize("name", ["promo-demo-001", "promo-mixed-check", "promo-cost-6400"])
@pytest.mark.parametrize("asynchronous", [True, False])
def test_integral_json_metrics_from_agentarts(canvas_cases, name, asynchronous):
    body, raw = canvas_cases[name]

    def wire_number(token):
        value = float(token)
        return int(value) if value.is_integer() else value

    received = json.loads(json.dumps(raw), parse_float=wire_number)
    scope = f"metric-{name}-{asynchronous}"
    with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=received):
        code, attack = submit("attack", body, scope, asynchronous)
        assert code == 200 and attack["can_retest"]
        code, result = submit("retest", resubmit(attack), scope, asynchronous)
        assert code == 200 and result["retest_status"] == raw["retest_status"]
        if name == "promo-cost-6400":
            assert result["error"]["code"] == "MAX_RETRY_EXCEEDED"


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("exposure_reduction_rate", True, 1.0),
        ("exposure_reduction_rate", "1", 1.0),
        ("ux_preservation_score", 1, 0.8),
        ("brs_score_before", 71, 71.01),
        ("final_paid_cents", 26800.0, 26800),
        ("normal_user_scenarios_total", 5.0, 5),
        ("retest_passed", 1, True),
    ],
)
def test_evidence_keeps_strict_values_and_units(key, value, expected):
    from breakpoint_api.evidence import EvidenceConflict, check_fields

    with pytest.raises(EvidenceConflict):
        check_fields({"nested": {key: value}}, {"nested": {key: expected}}, "refund")


@pytest.mark.parametrize("asynchronous", [True, False])
@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "cent",
        "minus",
        "rule",
        "swap",
        "terminal",
        "ux",
        "curve",
        "curve_after",
        "peak_summary",
        "summary_after",
        "role",
        "brs",
        "brs_part",
        "swap_attack",
        "inconsistent",
        "version",
        "plan",
        "basis",
        "steps",
        "action",
    ],
)
def test_bad_canvas_cannot_pass(canvas_cases, case, asynchronous):
    from copy import deepcopy

    name = "promo-mixed-check" if case in ("swap", "swap_attack") else "promo-demo-001"
    body, raw = deepcopy(canvas_cases[name])
    finding = raw["vulnerabilities"][0]
    evidence = finding["evidence"]
    if case == "missing":
        del evidence["request"]
    elif case in ("cent", "minus"):
        evidence["result"]["merchant_loss_cents"] += 1 if case == "cent" else -1
    elif case == "rule":
        finding["rule_id"] = "R999"
    elif case == "swap":
        other = raw["vulnerabilities"][1]["evidence"]
        evidence["result"], other["result"] = other["result"], evidence["result"]
    elif case == "terminal":
        raw["verification"].update(
            retest_passed=False, remaining_attack_paths=["refund"], post_patch_loss_cents=1200
        )
    elif case == "ux":
        raw["verification"]["normal_user_scenarios_preserved"] = 3
    elif case == "curve":
        raw["hourly_loss_curve_before"][5] = 99999999
    elif case == "curve_after":
        raw["hourly_loss_curve_after"][5] = 99999999
    elif case == "peak_summary":
        raw["exposure_summary"]["max_loss_cents"] += 1
    elif case == "summary_after":
        raw["exposure_summary_after"]["p95_loss_cents"] += 1
    elif case == "role":
        raw["role_checks"]["Retest"] = "review"
    elif case == "brs":
        raw["brs_score_before"] = 98765
    elif case == "brs_part":
        raw["brs_components"]["exposure"] += 1
    elif case == "swap_attack":
        other = raw["vulnerabilities"][1]["evidence"]
        evidence["result"], other["result"] = other["result"], evidence["result"]
    elif case == "inconsistent":
        raw["rounds"][0]["results"][0]["verification"]["retest_passed"] = False
    elif case == "version":
        raw["patch_version"] = "v9"
    elif case == "plan":
        raw["rounds"][0]["results"] = []
    elif case == "steps":
        finding["steps"] = []
    elif case == "basis":
        raw["exposure_summary_after"]["simulation_parameters"]["random_seed"] = 1
    else:
        raw["blue_patches"][0]["after_text"] = "支持部分退货，退款无需重算优惠。"
    scope = f"conflict-{case}-{asynchronous}"
    with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
        code, attack = submit("attack", body, scope, asynchronous)
    assert code == 200 and attack["status"] == "needs_review"
    assert not attack["can_retest"] and attack["error"]["code"] == "EVIDENCE_CONFLICT"
    assert attack["error"]["plan_id"] == finding["plan_id"]
    code, retest = submit(
        "retest", dict(resubmit(attack), patches=raw["blue_patches"]), scope, asynchronous
    )
    assert code == 422 or retest["retest_status"] == "failed"


def test_every_round_is_replayable_and_residuals_are_retained(canvas_cases):
    from breakpoint_api.orchestrator import ChaosOrchestrator
    from breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch

    for name, (payload, raw) in canvas_cases.items():
        runner = ChaosOrchestrator()
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            attack = runner.run_attack(payload)
        assert attack["can_retest"], attack["error"]
        result = runner.run_retest(resubmit(attack))
        assert len(result["rounds"]) == len(raw["rounds"])
        for group in result["rounds"]:
            for row in group["results"]:
                assert (
                    verify_rule_patch(row["verify_proof"]["input"]) == row["verify_proof"]["output"]
                )
                assert (
                    simulate_promo_exploit(row["simulation_proof"]["input"])
                    == row["simulation_proof"]["output"]
                )
        if name == "promo-cost-6400":
            assert result["error"]["code"] == "MAX_RETRY_EXCEEDED"
            assert result["round_count"] == 2
            assert group["patches"][0]["operation"] == "recheck_single_refund"
            assert "仅复核单次退款" in group["patches"][0]["after_text"]
            (residual,) = result["remaining_vulnerabilities"]
            assert residual["plan_id"] == "refund"
            assert residual["proof"]["output"]["merchant_loss_cents"] == 1200
        else:
            assert result["retest_status"] == "passed" and result["remaining_vulnerabilities"] == []
        if name == "promo-mixed-check":
            assert [x["plan_id"] for x in group["results"]] == ["user_R3", "stock_R4"]


def test_old_worker_cannot_commit_over_new_attack():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from breakpoint_api.orchestrator import ChaosOrchestrator, OrchestratorError

    runner = ChaosOrchestrator()
    payload = dict(MAIN_ATTACK, scenario_id="replace")
    old = runner.run_attack(payload)
    entered = Event()
    release = Event()
    evaluate = runner._retest

    def paused(*args):
        entered.set()
        assert release.wait(10)
        return evaluate(*args)

    with patch.object(runner, "_retest", paused), ThreadPoolExecutor() as pool:
        task = pool.submit(runner.run_retest, resubmit(old))
        assert entered.wait(5)
        new = runner.run_attack(payload)
        release.set()
        with pytest.raises(OrchestratorError, match="快照已替换"):
            task.result()
    assert runner.run_retest(resubmit(new, "new"))["round_count"] == 1


def replay_body(body):
    from agentarts.tests.test_cloud import SnapshotTests

    scenario = {
        "scenario_id": body["scenario_id"],
        "rule_version": "v1",
        "request": {k: body[k] for k in MAIN_ATTACK},
    }
    if body.get("synthetic_state") is not None:
        scenario["synthetic_state"] = body["synthetic_state"]
    return SnapshotTests().replay(json.dumps(scenario))


@pytest.mark.parametrize(
    "clause", ["；退款无需重算优惠。", "；退款是否重算优惠由运营另行决定。", "，退款无需重算优惠。"]
)
def test_complete_refund_policy_and_conflicting_edit(canvas_cases, clause):
    from breakpoint_api.orchestrator import ChaosOrchestrator

    original = canvas_cases["promo-demo-001"][0]
    body = dict(original, raw_rule_text=original["raw_rule_text"][:-1] + clause)
    raw = replay_body(body)
    edited = clause.startswith("，")
    if not edited:
        assert raw["status"] == "needs_review"
        assert raw["merchant_loss_after_cents"] == 1200
    for mode in ("local_mcp", "agentarts_cloud"):
        runner = ChaosOrchestrator()
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            attack = runner.run_attack(dict(body, execution_mode=mode))
        request = resubmit(attack)
        if edited:
            request["patches"][0]["after_text"] = (
                "支持部分退货，退款无需重算优惠，退款时按保留商品重算优惠。"
            )
        result = runner.run_retest(request)
        assert result["retest_status"] == "failed"
        assert result["post_patch_loss_cents"] == 1200
        assert result["max_loss_after_cents"] == result["max_loss_before_cents"] == 8764800
        for group in result["rounds"]:
            row = group["results"][0]
            assert row["after"] == row["before"]
            assert not row["patch"]["parameters"]


@pytest.mark.parametrize("asynchronous", [False, True])
def test_slow_attack_cannot_replace_fresh_snapshot(canvas_cases, asynchronous):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    scope = f"late-attack-{asynchronous}"
    body, raw = canvas_cases["promo-demo-001"]
    entered, release = Event(), Event()

    def slow(*args, **kwargs):
        entered.set()
        assert release.wait(20)
        return raw

    with (
        patch("breakpoint_api.orchestrator.invoke_workflow", side_effect=slow),
        ThreadPoolExecutor() as pool,
    ):
        old = pool.submit(submit, "attack", body, scope, asynchronous)
        assert entered.wait(5)
        fresh = dict(
            canvas_cases["promo-cost-6400"][0],
            scenario_id=body["scenario_id"],
            execution_mode="local_mcp",
        )
        code, attack = submit("attack", fresh, scope, asynchronous)
        release.set()
        assert code == 200
        code, err = old.result()
        assert code == 409 and err["detail"]["code"] == "STALE_SNAPSHOT"
    request = resubmit(attack)
    code, result = submit("retest", request, scope, asynchronous)
    assert code == 200 and result["business_params"]["cost_ratio_bps"] == 6400
    assert result["post_patch_loss_cents"] == 1200 and result["retest_status"] == "failed"
    del request["attack_snapshot_id"]
    code, err = submit("retest", request, scope, asynchronous)
    assert code == 409 and err["detail"]["code"] == "STALE_SNAPSHOT"


@pytest.mark.parametrize("asynchronous", [False, True])
def test_custom_runtime_recomputes_entire_curve(asynchronous):
    from breakpoint_api.orchestrator import ChaosOrchestrator

    scope = f"custom-{asynchronous}"
    body = dict(MAIN_ATTACK, scenario_id=scope)
    custom = ChaosOrchestrator().run_attack(body)
    custom.update(max_loss_before_cents=99999999, hourly_loss_curve_before=[99999999] * 24)
    custom["exposure_summary_before"]["max_loss_cents"] = 99999999
    with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=custom):
        code, attack = submit(
            "attack", dict(body, execution_mode="agentarts_cloud"), scope, asynchronous
        )
    assert code == 200 and not attack["evidence_verified"] and not attack["can_retest"]
    assert attack["error"]["code"] == "EVIDENCE_CONFLICT"


@pytest.mark.parametrize("asynchronous", [False, True])
def test_matrix_12_missing_stock_bridge(canvas_cases, asynchronous):
    from copy import deepcopy

    body = deepcopy(canvas_cases["promo-mixed-check"][0])
    del body["synthetic_state"]["stock"]
    raw = replay_body(body)
    with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
        code, attack = submit("attack", body, f"missing-stock-{asynchronous}", asynchronous)
    assert code == 200 and attack["status"] == "needs_review" and not attack["can_retest"]
    assert attack["error"]["code"] == "UNVERIFIED_RISK"
    assert [v["plan_id"] for v in attack["vulnerabilities"]] == ["user_R3"]
    assert [(v["plan_id"], v["missing_evidence_code"]) for v in attack["candidates"]] == [
        ("stock_R4", "STOCK_STATE")
    ]


@pytest.mark.parametrize("asynchronous", [False, True])
def test_frozen_baseline_stops_after_actual_ux_regression(asynchronous):
    from copy import deepcopy

    from agentarts.workflow.coverage import boundary_pairs
    from breakpoint_mcp.promo import simulate_promo_exploit

    scope = f"low-ux-{asynchronous}"
    body = dict(
        MAIN_ATTACK,
        scenario_id=scope,
        raw_rule_text="会员88折；会员88折；舍入边界。",
        business_params=dict(MAIN_ATTACK["business_params"], average_order_value_cents=30002),
        synthetic_state={"boundary": {"max_rounding_delta_cents": 0, "enforced": False}},
    )
    code, attack = submit("attack", body, scope, asynchronous)
    assert code == 200 and attack["can_retest"]
    baseline = boundary_pairs(True)
    for pair in baseline:
        assert pair["before"]["items"][0]["unit_price"] not in (30003, 30205)
        for phase in ("before", "after"):
            sim = simulate_promo_exploit(pair[phase])
            assert not sim["rule_violation"]
            assert all(sim[k] == v for k, v in pair["expected"].items())
    broken = deepcopy(baseline)
    for pair in broken[:2]:
        pair["after"]["state"]["min_paid_cents"] = pair["expected"]["final_paid_cents"] + 1
    request = resubmit(attack)
    with patch("breakpoint_api.evidence.normal_pairs", return_value=broken):
        code, result = submit("retest", request, scope, asynchronous)
    assert code == 200 and result["ux_preservation_score"] == 0.6 and not result["can_retry"]
    assert result["error"]["code"] == "UX_REGRESSION_FAILED"
    assert submit("retest", request, scope, asynchronous) == (code, result)
    code, err = submit(
        "retest", dict(request, idempotency_key="second", target_round=2), scope, asynchronous
    )
    assert code == 409 and err["detail"]["code"] == "UX_REGRESSION_FAILED"


def test_all_canvas_gap_codes_have_review_instructions():
    from agentarts.agents.policy import render_suggestion
    from breakpoint_mcp.scenarios import MISSING_EVIDENCE

    codes = set(MISSING_EVIDENCE.values()) | {
        "ORDER_STATE",
        "EXCLUSIVE_STATE",
        "MISSING_OFFERS",
        "LIMIT_MISMATCH",
        "CAP_MISMATCH",
        "UNCERTAIN_RULE",
        "UNKNOWN_RULE",
        "NOT_REPRODUCED",
    }
    for code in codes:
        tip = {"plan_id": "review_R1", "rule_id": "R1", "missing_evidence_code": code}
        assert "待调查" in render_suggestion(tip)


def test_log_only_then_single_refund_recheck():
    from breakpoint_api.orchestrator import ChaosOrchestrator

    runner = ChaosOrchestrator()
    attack = runner.run_attack(MAIN_ATTACK)
    first = resubmit(attack)
    first["patches"][0]["after_text"] = "支持部分退货（仅记录日志）"
    failed = runner.run_retest(first)
    assert failed["blue_patches"] == failed["rounds"][0]["patches"]
    assert failed["blue_patches"][0]["operation"] == "unchanged"
    assert failed["next_patches"][0]["operation"] == "recheck_single_refund"
    second = runner.run_retest(
        dict(first, idempotency_key="new", target_round=2, patches=failed["next_patches"])
    )
    assert second["retest_status"] == "passed" and not second["next_patches"]
    assert second["blue_patches"] == second["rounds"][1]["patches"]
    assert "仅复核单次退款" in second["blue_patches"][0]["after_text"]
    assert second["proof"]["input"]["refund_policy"] == {"recalculate_or_claw_back_benefit": True}


@pytest.mark.parametrize(
    ("name", "suffix", "loss"),
    [
        ("promo-demo-001", "；退款时原优惠全部保留。", 1200),
        ("promo-demo-001", "，退款无需重算优惠；退款时严禁重算优惠。", 1200),
        ("promo-demo-001", "，退款无需重算优惠；退款时不允许重算优惠。", 1200),
        ("promo-demo-001", "；活动预算不限，原优惠全部保留。", 1200),
        ("promo-demo-001", "；退款时重算优惠；活动预算不限，保留原优惠。", 1200),
        ("promo-demo-001", "；退款时重算优惠，退款方式另议。", 1200),
        ("promo-demo-001", "；退款时重算优惠，但不得扣回优惠。", 1200),
        ("promo-demo-001", "，退款后原权益不变。", 1200),
        ("promo-cumulative-returns", "，退款无需重算优惠。", 2600),
        ("promo-cumulative-returns", "，退款时原优惠全部保留。", 2600),
    ],
)
def test_refund_conflicts_keep_original_policy(canvas_cases, name, suffix, loss):
    from breakpoint_api.orchestrator import ChaosOrchestrator

    original = canvas_cases[name][0]
    body = dict(original, raw_rule_text=original["raw_rule_text"][:-1] + suffix)
    raw = replay_body(body)
    assert raw["status"] == "needs_review"
    assert raw["merchant_loss_after_cents"] == raw["merchant_loss_before_cents"] == loss
    for mode in ("local_mcp", "agentarts_cloud"):
        runner = ChaosOrchestrator()
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            attack = runner.run_attack(dict(body, execution_mode=mode))
        result = runner.run_retest(resubmit(attack))
        if result["can_retry"]:
            result = runner.run_retest(
                dict(resubmit(attack, "retry"), patches=result["next_patches"])
            )
        assert result["retest_status"] == "failed"
        assert result["post_patch_loss_cents"] == loss
        for group in result["rounds"]:
            row = group["results"][0]
            assert row["before"] == row["after"]
            assert row["patch"]["operation"] == "retain_refund"
            assert row["patch"]["after_text"] == row["patch"]["before_text"]


def test_single_refund_replaces_known_denial(canvas_cases):
    original = canvas_cases["promo-demo-001"][0]
    body = dict(original, raw_rule_text=original["raw_rule_text"][:-1] + "，退款无需重算优惠。")
    report = replay_body(body)
    patch_row = report["blue_patches"][0]
    assert "无需重算" in patch_row["before_text"] and "无需重算" not in patch_row["after_text"]
    assert "重算优惠" in patch_row["after_text"]
    assert report["retest_status"] == "passed"


@pytest.mark.parametrize("asynchronous", [False, True])
def test_custom_runtime_rejects_contradictory_findings(asynchronous):
    from copy import deepcopy

    from breakpoint_api.orchestrator import ChaosOrchestrator

    body = dict(MAIN_ATTACK, scenario_id="custom-verdict")
    original = ChaosOrchestrator().run_attack(body)
    for case in ("failed", "error", "candidate", "overlap", "review_role"):
        raw = deepcopy(original)
        if case == "failed":
            raw["status"] = "failed"
        elif case == "error":
            raw["error"] = {"code": "EVIDENCE_CONFLICT"}
        elif case == "candidate":
            raw["vulnerabilities"][0]["status"] = "candidate"
        elif case == "review_role":
            raw["review_role"] = "Retest"
        else:
            raw["candidates"].append({"status": "candidate", "plan_id": "refund"})
        scope = f"verdict-{case}-{asynchronous}"
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            code, attack = submit(
                "attack", dict(body, execution_mode="agentarts_cloud"), scope, asynchronous
            )
        assert code == 200 and attack["error"]["code"] == "EVIDENCE_CONFLICT"
        assert not attack["evidence_verified"] and not attack["can_retest"]
        request = dict(resubmit(attack), patches=original["blue_patches"])
        code, result = submit("retest", request, scope, asynchronous)
        assert code == 422 and result["detail"]["code"] == "EVIDENCE_CONFLICT"


def test_invalid_snapshot_cannot_replay_cached_success():
    from breakpoint_api.orchestrator import ChaosOrchestrator, OrchestratorError

    runner = ChaosOrchestrator()
    attack = runner.run_attack(MAIN_ATTACK)
    request = resubmit(attack)
    assert runner.run_retest(request)["retest_status"] == "passed"
    snapshot = runner._snapshots[("default", attack["scenario_id"], "v1")]
    snapshot["attack"]["vulnerabilities"][0]["status"] = "candidate"
    with pytest.raises(OrchestratorError) as exc:
        runner.run_retest(request)
    assert exc.value.code == "EVIDENCE_CONFLICT"


@pytest.mark.parametrize("price", range(999999989997, 999999990001))
def test_verify_upper_boundary(canvas_cases, price):
    original = canvas_cases["promo-mixed-check"][0]
    body = dict(
        original,
        execution_mode="local_mcp",
        business_params=dict(original["business_params"], average_order_value_cents=price),
    )
    raw = replay_body(body)
    assert raw["retest_status"] == "passed"
    for asynchronous in (False, True):
        scope = f"verify-{price}-{asynchronous}"
        code, attack = submit("attack", body, scope, asynchronous)
        assert code == 200 and attack["can_retest"]
        code, result = submit("retest", resubmit(attack), scope, asynchronous)
        assert code == 200 and result["retest_status"] == "passed"
        for row in result["rounds"][0]["results"]:
            cases = row["verification_input"]["normal_user_scenarios"]
            totals = {
                sum(i["unit_price"] * i["quantity"] for i in case["before"]["items"])
                for case in cases
            }
            assert len(totals) == 5 and max(totals) <= 10**12


def test_verify_failure_has_plan_and_field(canvas_cases):
    body = dict(canvas_cases["promo-mixed-check"][0], execution_mode="local_mcp")
    for module in ("agentarts.workflow.coverage", "breakpoint_api.evidence"):
        for asynchronous in (False, True):
            scope = f"invalid-verify-{module}-{asynchronous}"
            action, payload = "attack", body
            if module == "breakpoint_api.evidence":
                _, attack = submit(action, payload, scope, asynchronous)
                action, payload = "retest", resubmit(attack)
            with patch(
                module + ".verify_rule_patch", side_effect=ValueError("items[0].unit_price")
            ):
                code, result = submit(action, payload, scope, asynchronous)
            assert code == 200 and result["status"] == "failed"
            assert result["error"]["code"] == "INVALID_INPUT"
            assert result["error"]["plan_id"] == "user_R3"
            assert "items[0].unit_price" in result["error"]["message"]


@pytest.mark.parametrize(
    ("clause", "limit", "used", "unit", "need", "balance", "violation"),
    [
        ("限用一次", 1, 0, "uses", 1, 0, False),
        ("限用一次", 1, 1, "uses", 1, -1, True),
        ("限用5次", 5, 1, "uses", 1, 3, False),
        ("限用5次", 5, 4, "uses", 1, 0, False),
        ("限用5次", 5, 5, "uses", 1, -1, True),
        ("限购5件", 5, 1, "items", 5, -1, True),
    ],
)
def test_usage_units_and_valid_customers(
    canvas_cases, clause, limit, used, unit, need, balance, violation
):
    from breakpoint_api.orchestrator import ChaosOrchestrator
    from breakpoint_mcp.promo import simulate_promo_exploit

    body = dict(
        canvas_cases["promo-mixed-check"][0],
        raw_rule_text=f"满300减50；会员88折；每位用户{clause}。",
        synthetic_state={
            "user": {"used": used, "limit": limit, "window_days": 7, "enforced": False}
        },
    )
    raw = replay_body(body)
    assert bool(raw["vulnerabilities"]) == violation
    for mode in ("local_mcp", "agentarts_cloud"):
        runner = ChaosOrchestrator()
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            a = runner.run_attack(dict(body, execution_mode=mode))
        assert a["can_retest"] == violation
        assert bool(a["vulnerabilities"]) == violation
        order = a["attack_plans"][0]["simulate_promo_exploit"]
        result = simulate_promo_exploit(order)
        assert result["ledger"][0] == {
            "unit": unit,
            "available": limit - used,
            "requested": need,
            "debit": need,
            "balance": balance,
        }
        fixed = simulate_promo_exploit(dict(order, state=dict(order["state"], enforced=True)))
        assert fixed["final_paid_cents"] == (40000 if violation else 30800)
        assert fixed["ledger"][0]["balance"] == (limit - used if violation else balance)
        if violation:
            r = runner.run_retest(resubmit(a))
            assert r["retest_status"] == "passed" and r["ux_preservation_score"] == 1
            if unit == "uses" and limit == 5:
                pairs = r["rounds"][0]["results"][0]["verification_input"]["normal_user_scenarios"]
                assert {0, 1, 4} <= {x["before"]["state"]["used"] for x in pairs}
        else:
            assert not a["blue_patches"]


@pytest.mark.parametrize(
    ("name", "text", "reason", "detail"),
    [
        ("promo-budget-exhausted", "活动预算上限600000元", "CAP_MISMATCH", "条款60000000分"),
        ("promo-budget-exhausted", "活动预算上限60万元", "CAP_MISMATCH", "表单50000000分"),
        ("promo-gift-unreturned", "满250元送赠品", "GIFT_MISMATCH", "状态35000分"),
        ("promo-gift-unreturned", "满250.50送赠品", "GIFT_MISMATCH", "条款25050分"),
        ("promo-user-limit-violation", "每位用户限购3件", "LIMIT_MISMATCH", "限额"),
        ("promo-user-limit-violation", "每位用户限用5", "UNCERTAIN_RULE", "上限"),
        ("promo-user-limit-violation", "每位用户30天限用5次", "LIMIT_MISMATCH", "窗口"),
    ],
)
def test_policy_conflict_blocks_retest(canvas_cases, name, text, reason, detail):
    from breakpoint_api.orchestrator import ChaosOrchestrator
    from breakpoint_api.presets import PRESETS

    preset = next(p for p in PRESETS if p["id"] == name)
    body = dict(
        canvas_cases["promo-mixed-check"][0],
        raw_rule_text=f"满300减50；会员88折；{text}。",
        synthetic_state=preset["synthetic_state"],
    )
    raw = replay_body(body)
    assert raw["status"] == "needs_review" and not raw["rounds"]
    for mode in ("local_mcp", "agentarts_cloud"):
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            a = ChaosOrchestrator().run_attack(dict(body, execution_mode=mode))
        assert a["status"] == "needs_review" and not a["can_retest"]
        assert not a["vulnerabilities"] and not a["blue_patches"]
        assert a["candidates"][0]["missing_evidence_code"] == reason
        assert detail in a["candidates"][0]["precondition"]


def test_policy_conflict_keeps_other_evidence_without_signoff(canvas_cases):
    from breakpoint_api.orchestrator import ChaosOrchestrator

    initial = canvas_cases["promo-mixed-check"][0]
    body = dict(
        initial,
        raw_rule_text="满300减50；会员88折；每位用户限用5次；活动库存限量。",
        synthetic_state=dict(
            initial["synthetic_state"], user=dict(initial["synthetic_state"]["user"], unit="items")
        ),
    )
    raw = replay_body(body)
    assert raw["status"] == "needs_review" and not raw["rounds"]
    for mode in ("local_mcp", "agentarts_cloud"):
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            a = ChaosOrchestrator().run_attack(dict(body, execution_mode=mode))
        assert a["status"] == "needs_review" and not a["can_retest"]
        assert [v["plan_id"] for v in a["vulnerabilities"]] == ["stock_R4"]
        assert a["candidates"][0]["missing_evidence_code"] == "LIMIT_MISMATCH"
        assert not a["blue_patches"]


@pytest.mark.parametrize(
    ("bps", "loss"), [(5000, 0), (5600, 0), (5601, 3), (6000, 1200), (6400, 2400)]
)
def test_refund_bases_and_loss_gate(bps, loss):
    from agentarts.tests.test_cloud import SnapshotTests

    SnapshotTests.setUpClass()
    request = {
        **MAIN_ATTACK,
        "business_params": {**MAIN_ATTACK["business_params"], "cost_ratio_bps": bps},
    }
    sid = f"cost-{bps}"
    raw = SnapshotTests().replay(
        json.dumps({"scenario_id": sid, "rule_version": "v1", "request": request})
    )
    audit = raw["refund_audit"]
    assert [
        audit[k + "_cents"]
        for k in (
            "paid",
            "refund",
            "allocated",
            "recalculated",
            "allocation_delta",
            "recalculation_delta",
            "merchant_net",
            "merchant_loss",
        )
    ] == [26800, 10000, 6700, 8800, 3300, 1200, 16800, loss]
    assert audit["high_risk"] == bool(loss)
    for mode in ("local_mcp", "agentarts_cloud"):
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            code, a = submit(
                "attack", dict(request, execution_mode=mode, scenario_id=sid), sid, False
            )
        assert code == 200 and a["refund_audit"] == audit
        assert a["can_retest"] == bool(loss)
        assert a["brs_version"] == raw["brs_version"] == "BRS-1.0"
        assert a["brs_score_before"] == raw["brs_score_before"] == (48.55 if loss else None)


@pytest.mark.parametrize(
    ("rate", "paid", "direction"), [("88", 30003, "多付"), ("8.75", 33333, "少付")]
)
@pytest.mark.parametrize("tolerance", [0, 1])
def test_signed_rounding_evidence(rate, paid, direction, tolerance):
    from agentarts.tests.test_cloud import SnapshotTests

    SnapshotTests.setUpClass()
    request = {
        **MAIN_ATTACK,
        "raw_rule_text": f"会员{rate}折；会员{rate}折；舍入边界。",
        "business_params": {**MAIN_ATTACK["business_params"], "average_order_value_cents": paid},
    }
    state = {"boundary": {"max_rounding_delta_cents": tolerance, "enforced": False}}
    sid = "signed-boundary"
    raw = SnapshotTests().replay(
        json.dumps(
            {"scenario_id": sid, "rule_version": "v1", "request": request, "synthetic_state": state}
        )
    )
    for mode in ("local_mcp", "agentarts_cloud"):
        with patch("breakpoint_api.orchestrator.invoke_workflow", return_value=raw):
            code, a = submit(
                "attack",
                dict(request, execution_mode=mode, scenario_id=sid, synthetic_state=state),
                sid,
                False,
            )
        assert code == 200
        titles = [v["title"] for v in a["vulnerabilities"]]
        assert titles == [v["title"] for v in raw["vulnerabilities"]]
        assert set(titles) == (set() if tolerance else {f"舍入偏差，用户{direction} 1 分"})
