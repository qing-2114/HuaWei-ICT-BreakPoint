import json
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from breakpoint_api import agentarts_client as bridge
from breakpoint_api.main import app


@pytest.fixture
def environment(monkeypatch):
    monkeypatch.setenv("AGENTARTS_RUNTIME_URL", "https://workflow.invalid/invoke")
    monkeypatch.setenv("AGENTARTS_API_KEY", "test-token")


def invoke(response):
    with httpx.Client(transport=httpx.MockTransport(lambda _: response)) as client:
        return bridge.invoke_workflow({}, client=client)


@pytest.mark.parametrize("action", ["attack", "retest"])
def test_invalid_job_returns_structured_error(action):
    with TestClient(app, raise_server_exceptions=False) as client:
        res = client.post(f"/api/v1/chaos/jobs/{action}", json={})
    assert res.status_code == 422
    assert res.json()["detail"]["code"] == "INVALID_INPUT"


def test_config_state_is_consistent_with_preflight(environment, monkeypatch):
    with TestClient(app) as client:

        def status():
            return client.get("/api/v1/chaos/runtime/status").json()["agentarts"]

        assert status()["independent_mcp"] == "disabled"
        monkeypatch.setenv("BREAKPOINT_VERIFY_MCP_URL", "https://example.invalid/mcp")
        assert not status()["configured"] and status()["independent_mcp"] == "invalid"
        monkeypatch.setenv("BREAKPOINT_VERIFY_MCP_KEY", "test-secret")
        assert status()["configured"] and status()["independent_mcp"] == "configured"
        assert "test-secret" not in json.dumps(status())


@pytest.mark.parametrize("status", ["waiting", "failed", "error", None, {}, {"desc": "cancelled"}])
@pytest.mark.parametrize("event_stream", [True, False])
def test_failed_platform_status_cannot_sign_off(environment, status, event_stream):
    payload = {"status": status, "result": {"status": "completed", "scenario_id": "victim"}}
    raw = {"event": "workflow_finished", "data": payload}
    text = ("data: " if event_stream else "") + json.dumps(raw)
    with pytest.raises(bridge.AgentArtsClientError) as exc:
        invoke(httpx.Response(200, text=text))
    assert exc.value.code == "INVALID_AGENTARTS_RESPONSE"


def test_multiline_frame_preserves_business_failure(environment):
    failure = {"status": "failed", "scenario_id": "s", "error": {"code": "INVALID_INPUT"}}
    body = (
        "\ufeff: ping\r\nevent: workflow_finished\r\n"
        'data: {"status":"succeeded",\r\n'
        'data: "result":' + json.dumps(failure) + "}\r\n\r\ndata: [DONE]\r\n\r\n"
    )
    assert (
        invoke(
            httpx.Response(
                200, content=body.encode(), headers={"Content-Type": "text/event-stream"}
            )
        )
        == failure
    )
    assert invoke(httpx.Response(200, json=failure)) == failure


@pytest.mark.parametrize(
    "suffix",
    [
        "event: workflow_finished\n\n",
        'data: {"event":"workflow_failed"}\n\n',
        'event: workflow_finished\ndata: {"event":"message"}\n\n',
        'data: [DONE]\n\ndata: {"content":"x"}\n\n',
        "data: []\n\n",
    ],
)
def test_terminal_conflict_after_content(suffix):
    with pytest.raises(bridge.AgentArtsClientError):
        bridge.parse_sse_events('data: {"content":"{}"}\n\n' + suffix)


class SplitBody(httpx.SyncByteStream):
    def __init__(self):
        self.closed = False

    def __iter__(self):
        yield b'{"responseContent":'
        yield b'{"status":"completed"}}'

    def close(self):
        self.closed = True


def test_stream_limits_and_cleanup(environment, monkeypatch):
    body = SplitBody()
    monkeypatch.setattr(bridge, "MAX_RESPONSE_BYTES", 29)
    with pytest.raises(bridge.AgentArtsClientError, match="大小限制"):
        invoke(httpx.Response(200, stream=body))
    assert body.closed
    with pytest.raises(bridge.AgentArtsClientError, match="编码异常"):
        invoke(httpx.Response(200, content=b'{"responseContent":"\xff"}'))


def test_elapsed_deadline_fails_even_if_stream_keeps_producing(environment):
    body = SplitBody()
    with patch.object(bridge, "time") as clock, pytest.raises(bridge.AgentArtsClientError) as exc:
        clock.monotonic.side_effect = [0, 1, 301]
        invoke(httpx.Response(200, stream=body))
    assert exc.value.code == "AGENTARTS_TIMEOUT"
    assert body.closed


@pytest.mark.parametrize("event", ["workflow_started", "node_started", "node_finished"])
def test_disconnected_workflow_cannot_fall_back_to_partial_content(event):
    raw = "data: " + json.dumps({"event": event}) + '\n\ndata: {"content":"{}"}\n\n'
    with pytest.raises(bridge.AgentArtsClientError):
        bridge.parse_sse_events(raw)
