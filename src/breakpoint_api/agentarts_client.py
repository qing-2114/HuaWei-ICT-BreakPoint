import json
import math
import os
import re
import time
import uuid
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class AgentArtsClientError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 502):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _timeout_seconds() -> float:
    raw = os.getenv("AGENTARTS_TIMEOUT_SECONDS", "90").strip()
    try:
        value = float(raw)
    except ValueError:
        return 90.0
    return min(max(value, 5.0), 300.0) if math.isfinite(value) else 90.0


def _auth_headers() -> tuple[str, dict[str, str]]:
    auth_type = os.getenv("AGENTARTS_AUTH_TYPE", "api_key").strip().lower() or "api_key"
    if auth_type not in ("iam", "api_key"):
        return "invalid", {}
    if auth_type == "iam":
        token = os.getenv("AGENTARTS_IAM_TOKEN", "").strip()
        if not token or not token.isascii() or not token.isprintable():
            return auth_type, {}
        return auth_type, {"X-Auth-Token": token}
    api_key = os.getenv("AGENTARTS_API_KEY", "").strip()
    if not api_key or not api_key.isascii() or not api_key.isprintable():
        return auth_type, {}
    return auth_type, {"Authorization": f"Bearer {api_key}"}


def _session_id(raw: str | None = None) -> str:
    candidate = re.sub(r"[^a-z0-9-]", "-", (raw or "").lower()).strip("-")
    if not candidate:
        candidate = f"bp-{uuid.uuid4().hex[:12]}"
    return candidate[:32]


def _with_version(url: str) -> str:
    version = os.getenv("AGENTARTS_WORKFLOW_VERSION", "").strip()
    if not version:
        return url
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query.setdefault("version", version)
    return urlunparse(parsed._replace(query=urlencode(query)))


def endpoint_host(url: str) -> str | None:
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        if not host or parsed.username is not None or parsed.fragment or parsed.port == 0:
            return None
        if any(c.isspace() or ord(c) < 32 or c == "\\" for c in url):
            return None
        if parsed.scheme != "https" and not (
            parsed.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}
        ):
            return None
        return parsed.netloc
    except ValueError:
        return None


def _runtime_host(url: str) -> str | None:
    host = endpoint_host(url)
    if not host:
        return None
    version = os.getenv("AGENTARTS_WORKFLOW_VERSION", "").strip()
    versions = [
        v for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True) if k == "version"
    ]
    if len(versions) > 1 or (versions and version and versions[0] != version):
        return None
    return host


def runtime_status() -> dict:
    url = os.getenv("AGENTARTS_RUNTIME_URL", "").strip()
    auth_type, headers = _auth_headers()
    host = _runtime_host(url)
    configured = bool(host and headers)
    return {
        "configured": configured,
        "auth_type": auth_type,
        "endpoint_host": host,
        "workflow_version": os.getenv("AGENTARTS_WORKFLOW_VERSION", "").strip() or None,
        "timeout_seconds": int(_timeout_seconds()),
        "mode": "cloud_ready" if configured else "local_mcp_fallback_available",
    }


def _parse_json_text(raw: str) -> dict:
    cleaned = raw.strip()
    if cleaned.startswith("```") and cleaned.endswith("```"):
        cleaned = cleaned[3:-3].strip()
        if cleaned.startswith("json"):
            cleaned = cleaned[4:].strip()
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise ValueError("expected JSON object")
    return parsed


def _check_envelope(data):
    status = data.get("status", "succeeded")
    if isinstance(status, dict):
        status = status.get("desc")
    if data.get("error") or str(status).lower() != "succeeded":
        raise AgentArtsClientError(
            "INVALID_AGENTARTS_RESPONSE", "AgentArts 工作流未处于 succeeded 终态"
        )


def _extract_payload(data: dict) -> dict:
    if "status" in data and "scenario_id" in data:
        return data
    if "status" in data and "summary" in data and "outputs" not in data and "data" not in data:
        return data
    _check_envelope(data)
    for container_key in ("outputs", "data", "result"):
        container = data.get(container_key)
        if isinstance(container, dict):
            if container_key == "result" and "scenario_id" in container and "status" in container:
                return container
            _check_envelope(container)
            for leaf_key in ("responseContent", "result", "output", "text", "content"):
                leaf = container.get(leaf_key)
                if isinstance(leaf, dict):
                    return leaf
                if isinstance(leaf, str) and leaf.strip():
                    return _parse_json_text(leaf)
            nested_outputs = container.get("outputs")
            if isinstance(nested_outputs, dict):
                return _extract_payload(nested_outputs)
        elif isinstance(container, str) and container.strip():
            return _parse_json_text(container)
    for leaf_key in ("responseContent", "output", "text", "content"):
        leaf = data.get(leaf_key)
        if isinstance(leaf, dict):
            return leaf
        if isinstance(leaf, str) and leaf.strip():
            return _parse_json_text(leaf)
    raise AgentArtsClientError(
        "INVALID_AGENTARTS_RESPONSE",
        "AgentArts 响应缺少结构化业务结果",
    )


def _event_frames(body):
    event_type = ""
    lines = []
    for line in [*body.replace("\r\n", "\n").replace("\r", "\n").split("\n"), ""]:
        if not line.strip():
            if lines or event_type:
                yield event_type, "\n".join(lines).strip()
            event_type = ""
            lines = []
        elif line.startswith("event:"):
            event_type = line[6:].strip().lower()
            if event_type == "error":
                raise AgentArtsClientError("INVALID_AGENTARTS_RESPONSE", "AgentArts 流式执行失败")
        elif line.startswith("data:"):
            lines.append(line[5:].removeprefix(" "))


def parse_sse_events(body: str) -> dict:
    finished_event = None
    stream_error = "INVALID_AGENTARTS_RESPONSE"
    content_chunks: list[str] = []
    done = False
    workflow_started = False
    for event_type, chunk in _event_frames(body.removeprefix("\ufeff")):
        if done:
            raise AgentArtsClientError(stream_error, "AgentArts 结束标记后仍有事件")
        if chunk == "[DONE]":
            done = True
            continue
        if not chunk:
            if event_type == "workflow_finished":
                raise AgentArtsClientError(stream_error, "AgentArts 终态缺少数据")
            continue
        try:
            event = json.loads(chunk)
        except (ValueError, RecursionError) as exc:
            raise AgentArtsClientError(stream_error, "AgentArts SSE 事件 JSON 解析失败") from exc
        if not isinstance(event, dict):
            raise AgentArtsClientError(stream_error, "AgentArts SSE 事件结构异常")
        event_name = str(event.get("event", event_type)).lower()
        if event_name in ("workflow_started", "node_started", "node_finished"):
            workflow_started = True
        if event_type == "workflow_finished" and event_name != event_type:
            raise AgentArtsClientError(stream_error, "AgentArts 终态事件名称冲突")
        if event_name in ("error", "workflow_failed", "workflow_cancelled") or event.get("error"):
            raise AgentArtsClientError(stream_error, "AgentArts 流式执行返回错误事件")
        if event_name == "workflow_finished" or (
            not event_name and isinstance(event.get("data"), dict) and "status" in event["data"]
        ):
            if finished_event is not None:
                raise AgentArtsClientError(stream_error, "AgentArts 返回重复终态")
            _check_envelope(event)
            inner = event.get("data", event)
            if not isinstance(inner, dict):
                raise AgentArtsClientError(stream_error, "AgentArts 终态缺少结构化数据")
            _check_envelope(inner)
            finished_event = {"data": inner}
        elif isinstance(event.get("content"), str) and event["content"]:
            content_chunks.append(event["content"])
    if finished_event is not None:
        return _extract_payload(finished_event)
    if content_chunks and not workflow_started:
        try:
            return _parse_json_text("".join(content_chunks))
        except (ValueError, RecursionError) as exc:
            raise AgentArtsClientError(stream_error, "AgentArts 结构化内容不完整") from exc
    raise AgentArtsClientError(
        stream_error,
        "AgentArts SSE 流未收到 workflow_finished 或结构化内容终态",
    )


def _read_response(response, deadline):
    if response.status_code in (401, 403):
        raise AgentArtsClientError("AGENTARTS_AUTH_ERROR", "AgentArts 运行时鉴权失败")
    if not response.is_success:
        raise AgentArtsClientError(
            "INVALID_AGENTARTS_RESPONSE", f"AgentArts 运行时返回 HTTP {response.status_code}"
        )
    buf = bytearray()
    for chunk in response.iter_bytes():
        if time.monotonic() > deadline:
            raise httpx.ReadTimeout("workflow deadline")
        if len(buf) + len(chunk) > MAX_RESPONSE_BYTES:
            raise AgentArtsClientError("INVALID_AGENTARTS_RESPONSE", "AgentArts 响应超过大小限制")
        buf.extend(chunk)
    if time.monotonic() > deadline:
        raise httpx.ReadTimeout("workflow deadline")
    return buf.decode("utf-8-sig")


def invoke_workflow(
    query_payload: dict | str,
    *,
    session_id: str | None = None,
    request_id: str | None = None,
    client: httpx.Client | None = None,
) -> dict:
    url = os.getenv("AGENTARTS_RUNTIME_URL", "").strip()
    _, auth_headers = _auth_headers()
    if not _runtime_host(url) or not auth_headers:
        raise AgentArtsClientError(
            "AGENTARTS_NOT_CONFIGURED",
            "服务端尚未配置 AgentArts InvokeRuntime 地址或凭证，请配置环境变量后重试",
            status_code=503,
        )
    target_url = _with_version(url)
    query_text = (
        query_payload
        if isinstance(query_payload, str)
        else json.dumps(query_payload, ensure_ascii=False, separators=(",", ":"))
    )
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "x-hw-agentarts-session-id": _session_id(session_id),
        **auth_headers,
    }
    if request_id:
        headers["X-Request-ID"] = request_id
    body = {"inputs": {"query": query_text}}
    timeout = _timeout_seconds()
    verify_tls = os.getenv("AGENTARTS_VERIFY_TLS", "true").strip().lower() != "false"
    owns_client = client is None
    http_client = client or httpx.Client(timeout=timeout, verify=verify_tls, trust_env=False)
    headers["Accept-Encoding"] = "identity"
    deadline = time.monotonic() + timeout
    try:
        with http_client.stream(
            "POST", target_url, json=body, headers=headers, follow_redirects=False, timeout=timeout
        ) as response:
            content_type = response.headers.get("content-type", "").lower()
            text = _read_response(response, deadline)
    except UnicodeError as exc:
        raise AgentArtsClientError("INVALID_AGENTARTS_RESPONSE", "AgentArts 返回编码异常") from exc
    except httpx.TimeoutException as exc:
        raise AgentArtsClientError(
            "AGENTARTS_TIMEOUT",
            "调用 AgentArts 运行时超时，请检查云端工作流耗时或网络状态",
            status_code=504,
        ) from exc
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise AgentArtsClientError(
            "AGENTARTS_UNREACHABLE",
            "无法连接 AgentArts 运行时地址，请检查网络可达性与域名配置",
            status_code=502,
        ) from exc
    finally:
        if owns_client:
            http_client.close()

    try:
        if "text/event-stream" in content_type or text.lstrip().startswith(("data:", "event:")):
            return parse_sse_events(text)
        payload = json.loads(text)
        if not isinstance(payload, dict):
            raise ValueError("response must be a JSON object")
        return _extract_payload(payload)
    except AgentArtsClientError:
        raise
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise AgentArtsClientError(
            "INVALID_AGENTARTS_RESPONSE",
            "AgentArts 返回体无法解析为合规的业务 JSON",
            status_code=502,
        ) from exc
