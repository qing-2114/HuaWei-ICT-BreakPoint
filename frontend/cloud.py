import os
import re
import secrets
from pathlib import Path

import httpx
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

PORT = 18742
DIST = Path(__file__).with_name("dist")
RUNTIME = re.compile(
    r"https://[a-z0-9-]+\.[a-z0-9-]+\.huaweicloud-agentarts\.com"
    r"/runtimes/[A-Za-z0-9_-]+/invocations/?(?:\?endpoint=Latest)?"
)
ALLOWED = {
    "GET": r"health|api/v1/chaos/(?:presets|runtime/status|benchmark|jobs/[\w-]+)",
    "POST": r"api/v1/chaos/(?:jobs/)?(?:attack|retest)|v1/(?:attacks|retests)",
}


def create_app(
    runtime: str,
    dist: Path = DIST,
    transport: httpx.AsyncBaseTransport | None = None,
    *,
    port: int = PORT,
) -> FastAPI:
    if not RUNTIME.fullmatch(runtime):
        raise ValueError("请将 BREAKPOINT_CONSOLE_URL 设为指挥台的 HTTPS 运行时调用地址")
    base = runtime.partition("?")[0].rstrip("/")
    key = os.getenv("BREAKPOINT_CONSOLE_KEY", "").strip()
    session = "bp-" + secrets.token_hex(14)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])

    @app.middleware("http")
    async def protect_page(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.api_route("/health", methods=["GET"])
    @app.api_route("/api/{path:path}", methods=["GET", "POST"])
    @app.post("/v1/{path:path}")
    async def gateway(request: Request):
        origin = request.headers.get("origin")
        if origin and origin != f"http://127.0.0.1:{port}":
            return Response(status_code=403)
        if request.headers.get("sec-fetch-site") not in (None, "none", "same-origin"):
            return Response(status_code=403)
        path = request.url.path.removeprefix("/")
        if not re.fullmatch(ALLOWED[request.method], path):
            return Response(status_code=404)
        headers = {"X-Hw-Agentarts-Session-Id": session}
        if key:
            headers["X-BreakPoint-Access"] = key
        if scope := request.headers.get("x-caller-scope"):
            headers["X-Caller-Scope"] = scope
        body = None
        if request.method == "POST":
            if request.headers.get("content-type", "").partition(";")[0] != "application/json":
                return Response(status_code=415)
            headers["Content-Type"] = "application/json"
            body = await request.body()
        try:
            async with httpx.AsyncClient(
                timeout=120, transport=transport, trust_env=False
            ) as client:
                result = await client.request(
                    request.method,
                    f"{base}/{path}",
                    params={"endpoint": "Latest"},
                    headers=headers,
                    content=body,
                )
        except httpx.HTTPError:
            return Response(status_code=502)
        media_type = result.headers.get("content-type", "").partition(";")[0]
        if result.is_redirect or media_type != "application/json":
            return Response(status_code=result.status_code if result.is_error else 502)
        return Response(
            result.content,
            status_code=result.status_code,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    app.mount("/", StaticFiles(directory=dist, html=True))
    return app


if __name__ == "__main__":
    load_dotenv()
    uvicorn.run(
        create_app(os.getenv("BREAKPOINT_CONSOLE_URL", "").strip()), host="127.0.0.1", port=PORT
    )
