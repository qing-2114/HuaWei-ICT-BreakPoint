import hmac
import json
import os
import re
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from breakpoint_api import mcp_verifier
from breakpoint_api.agentarts_client import AgentArtsClientError, runtime_status
from breakpoint_api.benchmark import run_benchmark
from breakpoint_api.mcp_http import handle_mcp_request, verify_mcp_auth
from breakpoint_api.orchestrator import ChaosOrchestrator, OrchestratorError
from breakpoint_api.presets import PRESETS
from breakpoint_api.release import VERSION
from breakpoint_api.reporting import refund_audit
from breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch
from breakpoint_mcp.risk import estimate_financial_exposure


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class AttackRequest(StrictModel):
    scenario_id: str = Field(min_length=1, max_length=128)
    rule_version: str = Field(min_length=1, max_length=64)
    calculation: dict
    exposure: dict | None = None


class RetestRequest(StrictModel):
    scenario_id: str = Field(min_length=1, max_length=128)
    original_rule_version: str = Field(min_length=1, max_length=64)
    patched_rule_version: str = Field(min_length=1, max_length=64)
    verification: dict


app = FastAPI(title="BreakPoint API", version=VERSION)
orchestrator = ChaosOrchestrator()

_cors_raw = os.getenv(
    "BREAKPOINT_CORS_ORIGINS",
    "http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:4189,http://localhost:4189",
)
_cors_origins = [origin.strip() for origin in _cors_raw.split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Caller-Scope", "Accept", "Mcp-Session-Id"],
)

_SUBPATH = re.compile(r"^(?:/runtimes/[^/]+)?/invocations(?P<rest>/.*)$")
_EXACT_INV = re.compile(r"^(?:/runtimes/[^/]+)?/invocations$")


def _console_access(scope):
    target = os.getenv("AGENTARTS_RUNTIME_URL", "").strip()
    if not target or target.lower().startswith("http://"):
        return True
    expected = os.getenv("BREAKPOINT_CONSOLE_KEY", "").strip()
    if len(expected) < 32 or not expected.isascii() or not expected.isprintable():
        return False
    supplied = [value for key, value in scope["headers"] if key.lower() == b"x-breakpoint-access"]
    return len(supplied) == 1 and hmac.compare_digest(expected.encode(), supplied[0])


class RuntimeSubpathMiddleware:
    def __init__(self, asgi_app):
        self.app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope.get("path", "")
            method = scope.get("method", "")
            if (method == "POST" or "/jobs/" in path) and not _console_access(scope):
                rejected = JSONResponse(
                    {"detail": {"code": "CONSOLE_AUTH_REQUIRED", "message": "指挥台访问认证失败"}},
                    status_code=401,
                )
                await rejected(scope, receive, send)
                return
            if method in ("GET", "HEAD") and _EXACT_INV.match(path):
                query = scope.get("query_string", b"").decode("latin-1")
                target = f"invocations/?{query}" if query else "invocations/"
                response = RedirectResponse(url=target, status_code=307)
                await response(scope, receive, send)
                return
            match = _SUBPATH.match(path)
            if match:
                updated = dict(scope)
                updated["path"] = match.group("rest")
                if "raw_path" in updated and isinstance(updated["raw_path"], bytes):
                    updated["raw_path"] = match.group("rest").encode("utf-8")
                await self.app(updated, receive, send)
                return
        await self.app(scope, receive, send)


app.add_middleware(RuntimeSubpathMiddleware)


def _caller(scope: str | None) -> str:
    if scope and scope.strip():
        return scope.strip()[:64]
    return "default"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ping")
def ping():
    return {"status": "healthy"}


@app.post("/v1/attacks")
def attack(request: AttackRequest):
    try:
        result = simulate_promo_exploit(request.calculation)
        audit = refund_audit(request.calculation, result)
        if request.exposure is not None:
            result["exposure"] = estimate_financial_exposure(request.exposure)
        return {
            "scenario_id": request.scenario_id,
            "rule_version": request.rule_version,
            "status": "completed",
            "refund_audit": audit,
            "evidence_status": "review"
            if audit and not audit["high_risk"] and result["exploit_gain_cents"] > 0
            else "verified"
            if result["exploit_gain_cents"] > 0
            else "not_reproduced",
            "result": result,
        }
    except ValueError as error:
        raise HTTPException(
            status_code=422, detail={"code": "INVALID_INPUT", "message": str(error)}
        ) from error


@app.post("/v1/retests")
def retest(request: RetestRequest):
    try:
        result = verify_rule_patch(request.verification)
        return {
            "scenario_id": request.scenario_id,
            "original_rule_version": request.original_rule_version,
            "patched_rule_version": request.patched_rule_version,
            "status": "completed" if result["retest_passed"] else "needs_review",
            "result": result,
        }
    except ValueError as error:
        raise HTTPException(
            status_code=422, detail={"code": "INVALID_INPUT", "message": str(error)}
        ) from error


@app.get("/api/v1/chaos/presets")
def chaos_presets():
    return {"presets": PRESETS}


@app.get("/api/v1/chaos/runtime/status")
def chaos_runtime_status():
    status = runtime_status()
    status["independent_mcp"] = "disabled"
    if mcp_verifier.configured():
        try:
            mcp_verifier.preflight()
            status["independent_mcp"] = "configured"
        except AgentArtsClientError:
            status.update(configured=False, independent_mcp="invalid", mode="misconfigured")
    return {
        "release_version": VERSION,
        "local_mcp": {"ready": True, "engine": "breakpoint_mcp 0.1.0"},
        "agentarts": status,
    }


@app.get("/api/v1/chaos/benchmark")
def chaos_benchmark(refresh: bool = False):
    return run_benchmark(refresh=refresh)


@app.post("/api/v1/chaos/attack")
def chaos_attack(payload: dict, x_caller_scope: str | None = Header(default=None)):
    try:
        return orchestrator.run_attack(payload, caller_scope=_caller(x_caller_scope))
    except OrchestratorError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail={"code": error.code, "message": error.message},
        ) from error


@app.post("/api/v1/chaos/retest")
def chaos_retest(payload: dict, x_caller_scope: str | None = Header(default=None)):
    try:
        return orchestrator.run_retest(payload, caller_scope=_caller(x_caller_scope))
    except OrchestratorError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail={"code": error.code, "message": error.message},
        ) from error


@app.post("/api/v1/chaos/jobs/attack")
def chaos_job_attack(payload: dict, x_caller_scope: str | None = Header(default=None)):
    return _submit_job("attack", payload, x_caller_scope)


@app.post("/api/v1/chaos/jobs/retest")
def chaos_job_retest(payload: dict, x_caller_scope: str | None = Header(default=None)):
    return _submit_job("retest", payload, x_caller_scope)


def _submit_job(action, payload, x_caller_scope):
    try:
        return orchestrator.submit_job(action, payload, caller_scope=_caller(x_caller_scope))
    except OrchestratorError as error:
        raise HTTPException(
            status_code=error.status_code, detail={"code": error.code, "message": error.message}
        ) from error


@app.get("/api/v1/chaos/jobs/{job_id}")
def chaos_job_status(job_id: str, x_caller_scope: str | None = Header(default=None)):
    try:
        return orchestrator.get_job(job_id, caller_scope=_caller(x_caller_scope))
    except OrchestratorError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail={"code": error.code, "message": error.message},
        ) from error


@app.get("/runtimes/{runtime_name}/ping")
def runtime_ping(runtime_name: str):
    return {"status": "healthy", "runtime": runtime_name}


@app.post("/invocations")
@app.post("/runtimes/{runtime_name}/invocations")
def invocations(
    payload: dict,
    request: Request,
    runtime_name: str | None = None,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    x_caller_scope: str | None = Header(default=None),
):
    if isinstance(payload, dict) and payload.get("jsonrpc") == "2.0":
        return mcp_endpoint(payload, authorization=authorization, x_api_key=x_api_key)
    try:
        output = orchestrator.invoke_runtime(payload, caller_scope=_caller(x_caller_scope))
    except (OrchestratorError, json.JSONDecodeError) as error:
        code = error.code if isinstance(error, OrchestratorError) else "INVALID_INPUT"
        msg = error.message if isinstance(error, OrchestratorError) else "无效 JSON 输入"
        status_code = error.status_code if isinstance(error, OrchestratorError) else 422
        raise HTTPException(
            status_code=status_code, detail={"code": code, "message": msg}
        ) from error

    accept = request.headers.get("accept", "").lower()
    if payload.get("stream") is True or "text/event-stream" in accept:
        event = {
            "event": "workflow_finished",
            "data": {
                "status": {"code": 1, "desc": "succeeded"},
                "outputs": {"responseContent": json.dumps(output, ensure_ascii=False)},
            },
        }
        stream_body = f"data: {json.dumps(event, ensure_ascii=False)}\n\ndata: [DONE]\n\n"
        return StreamingResponse(iter([stream_body]), media_type="text/event-stream")
    return {
        "outputs": {"responseContent": json.dumps(output, ensure_ascii=False)},
        "result": output,
    }


@app.post("/mcp")
@app.post("/runtimes/{runtime_name}/mcp")
def mcp_endpoint(
    payload: dict,
    runtime_name: str | None = None,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
):
    if not verify_mcp_auth(authorization, x_api_key):
        raise HTTPException(
            status_code=401,
            detail={"code": "MCP_AUTH_ERROR", "message": "MCP Bearer 鉴权失败"},
        )
    response = handle_mcp_request(payload)
    if response is None:
        return Response(status_code=202)
    return response


def mount_frontend_if_configured(target_app: FastAPI) -> None:
    if os.getenv("BREAKPOINT_SERVE_FRONTEND", "").strip() != "1":
        return
    for base in (Path(__file__).resolve().parents[2], Path.cwd()):
        dist = base / "frontend" / "dist"
        if dist.is_dir():
            target_app.mount("/", StaticFiles(directory=dist, html=True), name="frontend")
            return


mount_frontend_if_configured(app)


def run():
    import uvicorn

    load_dotenv()
    uvicorn.run(
        app,
        host=os.getenv("BREAKPOINT_API_HOST", "127.0.0.1"),
        port=int(os.getenv("BREAKPOINT_API_PORT", "8000")),
    )
