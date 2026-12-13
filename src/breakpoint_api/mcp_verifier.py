import hashlib
import json
import os
import time
import uuid

import httpx

from breakpoint_api.agentarts_client import AgentArtsClientError, endpoint_host
from breakpoint_api.evidence import EvidenceConflict, require, same
from breakpoint_api.mcp_http import PROTOCOL_VERSION, SERVER_INFO
from breakpoint_api.release import VERSION
from breakpoint_mcp.risk import calculate_risk_metrics, estimate_financial_exposure


def configured():
    return any(
        os.getenv(k, "").strip() for k in ("BREAKPOINT_VERIFY_MCP_URL", "BREAKPOINT_VERIFY_MCP_KEY")
    )


def preflight():
    if not configured():
        return
    key = os.getenv("BREAKPOINT_VERIFY_MCP_KEY", "").strip()
    url = os.getenv("BREAKPOINT_VERIFY_MCP_URL", "").strip()
    if not (endpoint_host(url) and key and key.isascii() and key.isprintable()):
        raise AgentArtsClientError("MCP_CONFIG", "独立 MCP 复核地址或凭证无效，已停止调用", 503)


def digest(value):
    data = json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    )
    return hashlib.sha256(data.encode()).hexdigest()


def checks(attack, cloud, replay):
    for item in attack["vulnerabilities"]:
        yield (
            "simulate_promo_exploit",
            item["proof"]["input"],
            item["recalculated"],
            item["plan_id"],
            0,
        )
    for number, group in enumerate(replay, 1):
        for row in group["results"]:
            yield (
                "verify_rule_patch",
                row["verification_input"],
                row["verification"],
                row["plan_id"],
                number,
            )
            yield (
                "simulate_promo_exploit",
                row["after"],
                row["simulation"],
                row["plan_id"],
                number,
            )
    for stage, number in (("before", 0), ("after", len(replay))):
        params = dict(attack["simulation_params"])
        if stage == "after":
            params["loss_per_order_cents"] = cloud["simulation_after"][attack["loss_source"]]
        yield (
            "estimate_financial_exposure",
            params,
            estimate_financial_exposure(params),
            "all",
            number,
        )
        parts = cloud["brs_components_" + stage]
        scores = {
            "financial_exposure_score": parts["exposure"],
            "exploitability_score": parts["exploitability"],
            "impact_scope_score": parts["impact"],
            "evidence_confidence_score": parts["confidence"],
            "loss_before_cents": cloud["max_loss_before_cents"],
            "loss_after_cents": cloud["max_loss_after_cents"],
        }
        yield ("calculate_risk_metrics", scores, calculate_risk_metrics(scores), "all", number)


def rpc(client, url, request_id, method, params, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "mcp", "MCP_TIMEOUT")
    payload = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        payload["id"] = request_id
    with client.stream("POST", url, json=payload, timeout=min(remaining, 5)) as response:
        require(response.is_success, "mcp", "MCP_HTTP_ERROR")
        if request_id is None:
            require(response.status_code in (202, 204), "mcp", "MCP_NOTIFICATION")
            return None
        buf = bytearray()
        for chunk in response.iter_bytes():
            require(time.monotonic() <= deadline, "mcp", "MCP_TIMEOUT")
            require(len(buf) + len(chunk) <= 1024 * 1024, "mcp", "MCP_SIZE")
            buf.extend(chunk)
    data = json.loads(buf)
    require(
        isinstance(data, dict)
        and data.get("jsonrpc") == "2.0"
        and data.get("id") == request_id
        and "error" not in data
        and isinstance(data.get("result"), dict),
        "mcp",
        "MCP_RECEIPT",
    )
    return data["result"]


def verify(attack, cloud, replay, trace):
    url = os.getenv("BREAKPOINT_VERIFY_MCP_URL", "").strip()
    key = os.getenv("BREAKPOINT_VERIFY_MCP_KEY", "").strip()
    require(endpoint_host(url) and key and key.isascii() and key.isprintable(), "mcp", "MCP_CONFIG")
    require(
        cloud and replay and cloud.get("release_version") == VERSION, "mcp", "MCP_WORKFLOW_VERSION"
    )
    headers = {
        "Authorization": "Bearer " + key,
        "X-Request-ID": trace,
        "X-Hw-Agentarts-Session-Id": uuid.uuid4().hex,
        "Accept": "application/json, text/event-stream",
    }
    records = []
    deadline = time.monotonic() + 20
    try:
        with httpx.Client(headers=headers, trust_env=False, follow_redirects=False) as client:
            hello = rpc(
                client,
                url,
                trace + "-init",
                "initialize",
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "breakpoint-bridge", "version": VERSION},
                },
                deadline,
            )
            require(
                hello.get("serverInfo") == SERVER_INFO
                and hello.get("protocolVersion") == PROTOCOL_VERSION,
                "mcp",
                "MCP_VERSION",
            )
            rpc(client, url, None, "notifications/initialized", {}, deadline)
            for index, (tool, request, expected, pid, number) in enumerate(
                checks(attack, cloud, replay), 1
            ):
                call_id = f"{trace}-{index}"
                result = rpc(
                    client,
                    url,
                    call_id,
                    "tools/call",
                    {"name": tool, "arguments": {"payload": request}},
                    deadline,
                )
                require(
                    result.get("isError") is False
                    and same(result.get("structuredContent"), expected),
                    pid,
                    "MCP_RESULT",
                )
                content = result.get("content")
                require(
                    isinstance(content, list)
                    and len(content) == 1
                    and isinstance(content[0], dict)
                    and content[0].get("type") == "text"
                    and same(json.loads(content[0].get("text")), expected),
                    pid,
                    "MCP_CONTENT",
                )
                records.append(
                    {
                        "tool": tool,
                        "status": "ok",
                        "source": "INDEPENDENT_MCP",
                        "version": VERSION,
                        "request_id": call_id,
                        "plan_id": pid,
                        "round": number,
                        "input_sha256": digest(request),
                        "output_sha256": digest(expected),
                    }
                )
    except EvidenceConflict:
        raise
    except httpx.TimeoutException as exc:
        raise EvidenceConflict("mcp", "MCP_TIMEOUT") from exc
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, TypeError, RecursionError) as exc:
        raise EvidenceConflict("mcp", "MCP_UNAVAILABLE") from exc
    return records
