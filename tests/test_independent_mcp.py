import json
import socket
import threading
import time
from unittest.mock import patch

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

from breakpoint_api.agentarts_client import AgentArtsClientError, parse_sse_events, runtime_status
from breakpoint_api.main import app
from breakpoint_api.mcp_http import handle_mcp_request
from breakpoint_api.orchestrator import ChaosOrchestrator
from tools import receipt_audit


@pytest.fixture(scope="module")
def canvas():
    receipt_audit.SnapshotTests.setUpClass()
    runner = receipt_audit.SnapshotTests()
    return {key: receipt_audit.replay(runner, key) for key in receipt_audit.CASES}


def payload(key):
    case = receipt_audit.CASES[key]["query"]
    return dict(
        case["request"],
        scenario_id=case["scenario_id"],
        rule_version=case["rule_version"],
        synthetic_state=case.get("synthetic_state"),
        execution_mode="agentarts_cloud",
    )


@pytest.fixture
def configured(monkeypatch):
    for name, value in {
        "AGENTARTS_RUNTIME_URL": "https://workflow.invalid/invoke",
        "AGENTARTS_API_KEY": "test-workflow",
        "AGENTARTS_AUTH_TYPE": "api_key",
        "AGENTARTS_WORKFLOW_VERSION": "",
        "BREAKPOINT_VERIFY_MCP_URL": "https://mcp.invalid/mcp",
        "BREAKPOINT_VERIFY_MCP_KEY": "test-verifier",
        "BREAKPOINT_MCP_API_KEY": "test-verifier",
    }.items():
        monkeypatch.setenv(name, value)


@pytest.fixture
def loopback(canvas, configured, monkeypatch):
    service = FastAPI()
    calls = []

    @service.middleware("http")
    async def record(request, call_next):
        calls.append(
            (request.url.path, request.headers["x-request-id"], request.headers["authorization"])
        )
        return await call_next(request)

    @service.post("/workflow")
    async def workflow(request: Request):
        data = await request.json()
        query = json.loads(data["inputs"]["query"])
        key = next(k for k in canvas if receipt_audit.CASES[k]["query"] == query)
        event = {
            "event": "workflow_finished",
            "data": {
                "status": {"desc": "succeeded"},
                "outputs": {"responseContent": json.dumps(canvas[key], ensure_ascii=False)},
            },
        }
        return StreamingResponse(
            iter(["data: " + json.dumps(event) + "\n\n"]), media_type="text/event-stream"
        )

    service.mount("/", app)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{sock.getsockname()[1]}"
        monkeypatch.setenv("AGENTARTS_RUNTIME_URL", base + "/workflow")
        monkeypatch.setenv("BREAKPOINT_VERIFY_MCP_URL", base + "/mcp")
        server = uvicorn.Server(uvicorn.Config(service, log_level="error", ws="none"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(250):
                if server.started:
                    break
                time.sleep(0.02)
            assert server.started
            yield calls
        finally:
            server.should_exit = True
            thread.join(5)
            assert not thread.is_alive()


@pytest.mark.parametrize("key", list(receipt_audit.CASES))
def test_live_http_cross_check(loopback, key):
    expected = receipt_audit.CASES[key]["summary"].get("retest")
    counts = {"16": 19, "17": 19, "05": 9, "06_[5000, 5000]": 9, "promo-cost-6400": 9, "08+12": 10}
    total = counts.get(key, 7) if expected else 0
    engine = ChaosOrchestrator()
    attack = engine.run_attack(payload(key))
    trace = attack["trace_ref"].split(":")[1]
    assert loopback[0] == ("/workflow", trace, "Bearer test-workflow")
    assert "test-verifier" not in json.dumps(attack)
    if not total:
        assert len(loopback) == 1 and not attack["can_retest"]
        assert "independent_mcp" not in attack and "mcp_verification" not in attack
        return
    assert attack["can_retest"], attack.get("error")
    assert loopback[1:] == [("/mcp", trace, "Bearer test-verifier")] * (total + 2)
    records = attack["independent_mcp"]
    assert len(records) == total
    assert {r["tool"] for r in records} == set(receipt_audit.TOOLS) - {"risk_after"}
    for index, row in enumerate(records, 1):
        assert row["request_id"] == f"{trace}-{index}"
        assert len(row["input_sha256"]) == len(row["output_sha256"]) == 64
    request = {
        "scenario_id": attack["scenario_id"],
        "original_rule_version": "v1",
        "attack_snapshot_id": attack["attack_snapshot_id"],
        "patches": attack["blue_patches"],
        "random_seed": attack["random_seed"],
        "idempotency_key": "test-replay",
    }
    result = engine.run_retest(request)
    assert result["trace_ref"] == attack["trace_ref"]
    assert result["retest_status"] == receipt_audit.CASES[key]["summary"]["retest"]
    assert engine.run_retest(request) == result
    assert len(loopback) == total + 3


@pytest.mark.parametrize(
    "code",
    [
        "MCP_VERSION",
        "MCP_RECEIPT",
        "MCP_TIMEOUT",
        "MCP_RESULT",
        "MCP_CONTENT",
        "MCP_HTTP_ERROR",
        "MCP_SIZE",
    ],
)
def test_invalid_independent_result_stops_retest(canvas, configured, code):
    def handler(req):
        body = json.loads(req.content)
        if code == "MCP_TIMEOUT":
            raise httpx.ReadTimeout("hidden")
        if code == "MCP_HTTP_ERROR":
            return httpx.Response(401, text="hidden")
        if code == "MCP_SIZE":
            return httpx.Response(200, content=b"x" * (1024 * 1024 + 1))
        result = handle_mcp_request(body)
        if result is None:
            return httpx.Response(202)
        if code == "MCP_VERSION":
            result["result"]["serverInfo"] = {"version": "old"}
        if code == "MCP_RECEIPT":
            result["id"] = "different"
        if code == "MCP_CONTENT" and body["method"] == "tools/call":
            result["result"]["content"][0]["text"] = "{}"
        if code == "MCP_RESULT" and body["method"] == "tools/call":
            result["result"]["structuredContent"]["merchant_loss_cents"] += 1
        return httpx.Response(200, json=result)

    http = httpx.Client(transport=httpx.MockTransport(handler))
    with (
        patch("breakpoint_api.orchestrator.invoke_workflow", return_value=canvas["01+04"]),
        patch("breakpoint_api.mcp_verifier.httpx.Client", return_value=http),
    ):
        data = ChaosOrchestrator().run_attack(payload("01+04"))
    assert data["error"]["code"] == "EVIDENCE_CONFLICT"
    assert code in data["error"]["message"]
    assert not data["can_retest"] and not data["blue_patches"]
    assert "hidden" not in json.dumps(data)


def test_incomplete_configuration_prevents_workflow(configured, monkeypatch):
    monkeypatch.delenv("BREAKPOINT_VERIFY_MCP_KEY")
    with patch("breakpoint_api.orchestrator.invoke_workflow") as workflow:
        data = ChaosOrchestrator().run_attack(payload("01+04"))
    workflow.assert_not_called()
    assert data["error"]["code"] == "MCP_CONFIG"


@pytest.mark.parametrize(
    "url",
    [
        "https://name:secret@example.org",
        "https://[bad",
        "http://example.org",
        "https://example.org:bad",
        "https://example.org?version=old",
        "https://example.org?version=x&version=x",
    ],
)
def test_invalid_endpoint_is_not_advertised(configured, monkeypatch, url):
    monkeypatch.setenv("AGENTARTS_RUNTIME_URL", url)
    monkeypatch.setenv("AGENTARTS_WORKFLOW_VERSION", "x")
    monkeypatch.setenv("AGENTARTS_TIMEOUT_SECONDS", "nan")
    status = runtime_status()
    assert not status["configured"] and status["endpoint_host"] is None
    assert status["timeout_seconds"] == 90


@pytest.mark.parametrize("sequence", ["EF", "FE", "FF", "E"])
def test_error_and_duplicate_terminals_rejected(sequence):
    events = {
        "E": {"event": "error", "error": "hidden"},
        "F": {
            "event": "workflow_finished",
            "data": {"status": {"desc": "succeeded"}, "result": {"status": "completed"}},
        },
    }
    with pytest.raises(AgentArtsClientError) as err:
        parse_sse_events("".join("data: " + json.dumps(events[k]) + "\n\n" for k in sequence))
    assert "hidden" not in str(err.value)


def test_native_event_names_and_error_after_content():
    success = (
        'event: workflow_finished\ndata: {"status":{"desc":"succeeded"},'
        '"result":{"status":"completed"}}\n\n'
    )
    assert parse_sse_events(success) == {"status": "completed"}
    with pytest.raises(AgentArtsClientError):
        parse_sse_events(success + "event: error\ndata: {}\n\n")


def test_invalid_tool_name():
    result = handle_mcp_request(
        {"id": "bad", "jsonrpc": "2.0", "method": "tools/call", "params": {"name": []}}
    )
    assert result["error"]["code"] == -32602
