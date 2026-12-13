import json
import os
import re
import uuid
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx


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
    return min(max(value, 5.0), 300.0)


def _auth_headers() -> tuple[str, dict[str, str]]:
    auth_type = os.getenv("AGENTARTS_AUTH_TYPE", "api_key").strip().lower() or "api_key"
    if auth_type == "iam":
        token = os.getenv("AGENTARTS_IAM_TOKEN", "").strip()
        if not token:
            return auth_type, {}
        return auth_type, {"X-Auth-Token": token}
    api_key = os.getenv("AGENTARTS_API_KEY", "").strip()
    if not api_key:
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


def runtime_status() -> dict:
    url = os.getenv("AGENTARTS_RUNTIME_URL", "").strip()
    auth_type, headers = _auth_headers()
    parsed = urlparse(url) if url else None
    valid_url = bool(parsed and parsed.scheme in ("http", "https") and parsed.netloc)
    configured = valid_url and bool(headers)
    return {
        "configured": configured,
        "auth_type": auth_type,
        "endpoint_host": parsed.netloc if valid_url and parsed else None,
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


def _extract_payload(data: dict) -> dict:
    if "status" in data and ("scenario_id" in data or "error" in data or "summary" in data):
        return data
    for container_key in ("outputs", "data", "result"):
        container = data.get(container_key)
        if isinstance(container, dict):
            if "status" in container and isinstance(container["status"], dict):
                desc = str(container["status"].get("desc", "")).lower()
                if desc and desc != "succeeded":
                    raise AgentArtsClientError(
                        "INVALID_AGENTARTS_RESPONSE",
                        f"AgentArts 工作流未处于 succeeded 终态（{desc}）",
                    )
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


def parse_sse_events(body: str) -> dict:
    finished_event = None
    error_message = None
    content_chunks: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line.startswith("data:"):
            continue
        chunk = line[5:].strip()
        if not chunk or chunk == "[DONE]":
            continue
        try:
            event = json.loads(chunk)
        except json.JSONDecodeError as exc:
            raise AgentArtsClientError(
                "INVALID_AGENTARTS_RESPONSE",
                "AgentArts SSE 事件 JSON 解析失败",
            ) from exc
        if not isinstance(event, dict):
            continue
        event_name = str(event.get("event", "")).lower()
        if event_name == "error" or event.get("error"):
            error_message = "AgentArts 流式执行返回错误事件"
        if event_name == "workflow_finished" or (
            isinstance(event.get("data"), dict) and "status" in event["data"]
        ):
            finished_event = event
        elif isinstance(event.get("content"), str) and event["content"]:
            content_chunks.append(event["content"])
    if error_message and finished_event is None and not content_chunks:
        raise AgentArtsClientError("INVALID_AGENTARTS_RESPONSE", error_message)
    if finished_event is not None:
        inner = finished_event.get("data", finished_event)
        if isinstance(inner, dict) and isinstance(inner.get("status"), dict):
            desc = str(inner["status"].get("desc", "")).lower()
            if desc != "succeeded":
                raise AgentArtsClientError(
                    "INVALID_AGENTARTS_RESPONSE",
                    f"AgentArts 工作流终态非 succeeded（{desc or 'unknown'}）",
                )
        return _extract_payload(finished_event)
    if content_chunks:
        return _parse_json_text("".join(content_chunks))
    raise AgentArtsClientError(
        "INVALID_AGENTARTS_RESPONSE",
        "AgentArts SSE 流未收到 workflow_finished 或结构化内容终态",
    )


def invoke_workflow(
    query_payload: dict | str,
    *,
    session_id: str | None = None,
    client: httpx.Client | None = None,
) -> dict:
    url = os.getenv("AGENTARTS_RUNTIME_URL", "").strip()
    _, auth_headers = _auth_headers()
    parsed = urlparse(url) if url else None
    if not (parsed and parsed.scheme in ("http", "https") and parsed.netloc) or not auth_headers:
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
    body = {"inputs": {"query": query_text}}
    timeout = _timeout_seconds()
    verify_tls = os.getenv("AGENTARTS_VERIFY_TLS", "true").strip().lower() != "false"
    owns_client = client is None
    http_client = client or httpx.Client(timeout=timeout, verify=verify_tls)
    try:
        response = http_client.post(target_url, json=body, headers=headers)
    except httpx.TimeoutException as exc:
        raise AgentArtsClientError(
            "AGENTARTS_TIMEOUT",
            "调用 AgentArts 运行时超时，请检查云端工作流耗时或网络状态",
            status_code=504,
        ) from exc
    except httpx.HTTPError as exc:
        raise AgentArtsClientError(
            "AGENTARTS_UNREACHABLE",
            "无法连接 AgentArts 运行时地址，请检查网络可达性与域名配置",
            status_code=502,
        ) from exc
    finally:
        if owns_client:
            http_client.close()

    if response.status_code in (401, 403):
        raise AgentArtsClientError(
            "AGENTARTS_AUTH_ERROR",
            "AgentArts 运行时鉴权失败，请检查服务端 API Key 或 IAM 令牌",
            status_code=502,
        )
    if response.status_code >= 400:
        raise AgentArtsClientError(
            "INVALID_AGENTARTS_RESPONSE",
            f"AgentArts 运行时返回 HTTP {response.status_code}",
            status_code=502,
        )

    content_type = response.headers.get("content-type", "").lower()
    try:
        if "text/event-stream" in content_type or response.text.lstrip().startswith("data:"):
            return parse_sse_events(response.text)
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("response must be a JSON object")
        return _extract_payload(payload)
    except AgentArtsClientError:
        raise
    except (ValueError, KeyError, TypeError) as exc:
        raise AgentArtsClientError(
            "INVALID_AGENTARTS_RESPONSE",
            "AgentArts 返回体无法解析为合规的业务 JSON",
            status_code=502,
        ) from exc
