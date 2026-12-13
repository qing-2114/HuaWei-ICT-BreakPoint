import httpx
import pytest
from fastapi.testclient import TestClient

from frontend.cloud import PORT, create_app

RUNTIME = "https://demo.cn-example-1.huaweicloud-agentarts.com/runtimes/console/invocations"
ORIGIN = f"http://127.0.0.1:{PORT}"


def make_client(tmp_path, handler):
    (tmp_path / "index.html").write_text("local console", encoding="utf-8")
    app = create_app(RUNTIME + "/?endpoint=Latest", tmp_path, httpx.MockTransport(handler))
    return TestClient(app, base_url=ORIGIN)


@pytest.mark.parametrize(
    "url",
    [
        "",
        RUNTIME.replace("https:", "http:"),
        RUNTIME.replace("demo.", "user@demo."),
        RUNTIME.replace(".com/", ".com.example/"),
        RUNTIME + "/other",
        RUNTIME + "?key=secret",
    ],
)
def test_reject_invalid_runtime(tmp_path, url):
    with pytest.raises(ValueError, match="BREAKPOINT_CONSOLE_URL"):
        create_app(url, tmp_path)


def test_static_local_and_api_session(tmp_path):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"status": "ok"}, headers={"set-cookie": "cloud=test"})

    with make_client(tmp_path, handler) as client:
        page = client.get("/", headers={"sec-fetch-site": "cross-site"})
        assert page.text == "local console"
        assert page.headers["x-frame-options"] == "DENY"
        assert not requests
        for path in (
            "health",
            "api/v1/chaos/presets",
            "api/v1/chaos/runtime/status",
            "api/v1/chaos/jobs/job-1",
            "api/v1/chaos/benchmark",
        ):
            response = client.get(f"/{path}?endpoint=Other")
            assert response.json() == {"status": "ok"}
            assert str(requests[-1].url) == f"{RUNTIME}/{path}?endpoint=Latest"
            assert "set-cookie" not in response.headers
            assert response.headers["cache-control"] == "no-store"
        for path in (
            "api/v1/chaos/attack",
            "api/v1/chaos/retest",
            "api/v1/chaos/jobs/attack",
            "api/v1/chaos/jobs/retest",
            "v1/attacks",
            "v1/retests",
        ):
            response = client.post(
                "/" + path,
                json={"test": True},
                headers={
                    "origin": ORIGIN,
                    "x-caller-scope": "ui-1",
                    "authorization": "test",
                    "cookie": "client=test",
                    "x-hw-agentarts-session-id": "from-browser",
                },
            )
            assert response.status_code == 200
            sent = requests[-1]
            assert str(sent.url) == f"{RUNTIME}/{path}?endpoint=Latest"
            assert sent.method == "POST" and sent.content == response.request.content
            assert sent.headers["x-caller-scope"] == "ui-1"
            assert "authorization" not in sent.headers and "cookie" not in sent.headers
        sessions = {r.headers["x-hw-agentarts-session-id"] for r in requests}
        assert len(sessions) == 1 and sessions.pop().startswith("bp-")


def test_rejected_requests_stay_local(tmp_path):
    def unexpected(request):
        pytest.fail(f"unexpected upstream request {request.url}")

    with make_client(tmp_path, unexpected) as client:
        assert client.get("/health", headers={"host": "other.test"}).status_code == 400
        assert client.get("/health", headers={"sec-fetch-site": "cross-site"}).status_code == 403
        path = "/api/v1/chaos/attack"
        assert (
            client.post(path, json={}, headers={"origin": "https://other.test"}).status_code == 403
        )
        assert client.post(path, content=b"{}").status_code == 415
        assert client.get(path).status_code == 404
        assert client.post("/api/v1/chaos/presets", json={}).status_code == 404
        assert client.post("/mcp", json={}).status_code in (404, 405)


def test_upstream_errors_and_redirects(tmp_path):
    responses = iter(
        [
            httpx.Response(409, json={"detail": "conflict"}),
            httpx.Response(302, headers={"location": "https://other.test"}),
            httpx.Response(200, html="<h1>login</h1>"),
            httpx.Response(401, text="unauthorized"),
        ]
    )

    def handler(request):
        result = next(responses, None)
        if result is None:
            raise httpx.ConnectError("unavailable")
        return result

    with make_client(tmp_path, handler) as client:
        conflict = client.get("/health")
        assert conflict.status_code == 409 and conflict.json()["detail"] == "conflict"
        for expected in (502, 502, 401, 502):
            response = client.get("/health")
            assert response.status_code == expected and not response.content
