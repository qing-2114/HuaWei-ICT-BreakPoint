import hmac
import json
import os

from breakpoint_api.release import VERSION
from breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch
from breakpoint_mcp.risk import calculate_risk_metrics, estimate_financial_exposure

PROTOCOL_VERSION = "2025-03-26"
SERVER_INFO = {"name": "breakpoint-chaos-mcp", "version": VERSION}

TOOLS = {
    "simulate_promo_exploit": {
        "handler": simulate_promo_exploit,
        "description": (
            "Deterministic promotion stacking, refund, and state-exploit "
            "calculator in integer cents."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
        },
    },
    "estimate_financial_exposure": {
        "handler": estimate_financial_exposure,
        "description": (
            "Parameterized Monte Carlo financial exposure simulator with fixed random seed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
        },
    },
    "verify_rule_patch": {
        "handler": verify_rule_patch,
        "description": (
            "Verifies patched promotion rules against attack paths and "
            "normal-user baseline scenarios."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
        },
    },
    "calculate_risk_metrics": {
        "handler": calculate_risk_metrics,
        "description": (
            "Computes BRS weighted risk score and exposure reduction rate in deterministic math."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
        },
    },
}


def verify_mcp_auth(authorization: str | None, api_key: str | None = None) -> bool:
    expected = os.getenv("BREAKPOINT_MCP_API_KEY", "").strip()
    if not expected:
        return True
    if isinstance(authorization, str) and hmac.compare_digest(authorization, f"Bearer {expected}"):
        return True
    return isinstance(api_key, str) and hmac.compare_digest(api_key, expected)


def _rpc_error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def handle_mcp_request(body: dict) -> dict | None:
    if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
        return _rpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")
    request_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        items = [
            {
                "name": name,
                "description": spec["description"],
                "inputSchema": spec["inputSchema"],
            }
            for name, spec in TOOLS.items()
        ]
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": items}}
    if method == "tools/call":
        if not isinstance(params, dict):
            return _rpc_error(request_id, -32602, "params must be an object")
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or name not in TOOLS:
            return _rpc_error(request_id, -32602, f"Unknown tool: {name}")
        if not isinstance(arguments, dict):
            return _rpc_error(request_id, -32602, "arguments must be an object")
        payload = arguments.get("payload", arguments)
        try:
            output = TOOLS[name]["handler"](payload)
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"code": "INVALID_INPUT", "message": str(exc)},
                                ensure_ascii=False,
                            ),
                        }
                    ],
                    "isError": True,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(output, ensure_ascii=False)}],
                "structuredContent": output,
                "isError": False,
            },
        }
    return _rpc_error(request_id, -32601, f"Method not found: {method}")
