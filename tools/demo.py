import argparse
import hashlib
import os
import socket
import threading
import time
import webbrowser

import httpx
import uvicorn
from dotenv import dotenv_values

from frontend.cloud import DIST, create_app
from tools.demo_probe import API, ROOT, VERSION, probe, require


def prepare(mode, port):
    if mode == "local":
        from frontend.serve import app

        return app
    config = dotenv_values(ROOT / ".env", interpolate=False)
    for field in ("BREAKPOINT_CONSOLE_URL", "BREAKPOINT_CONSOLE_KEY"):
        os.environ.setdefault(field, config.get(field) or "")
    url = os.environ["BREAKPOINT_CONSOLE_URL"].strip()
    record = probe(url)
    for name, digest in record["assets"].items():
        require(hashlib.sha256((DIST / name).read_bytes()).hexdigest() == digest, "asset drift")
    if mode == "bridge":
        require(record["bridge_configured"] is True, "workflow unavailable")
    return create_app(url, port=port)


def run(mode, check=False):
    verified = threading.Event()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        app = prepare(mode, sock.getsockname()[1])
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))
        sock.listen(32)
        url = f"http://127.0.0.1:{sock.getsockname()[1]}/"

        def ready():
            try:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(0.05)
                require(server.started, "startup")
                with httpx.Client(base_url=url, trust_env=False, timeout=15) as client:
                    require(client.get("/").content == (DIST / "index.html").read_bytes(), "page")
                    status = client.get(API + "runtime/status").json()
                    require(
                        status["release_version"] == VERSION and status["local_mcp"]["ready"],
                        "status",
                    )
                    if mode == "bridge":
                        cloud = status["agentarts"]
                        require(
                            cloud["configured"] and cloud["independent_mcp"] == "configured", "mcp"
                        )
                    if mode == "local":
                        require(not status["agentarts"]["configured"], "local isolation")
                verified.set()
                print(f"BreakPoint {VERSION} · {mode} · {url}", flush=True)
                if not check:
                    if mode == "bridge":
                        print("请在通道下拉框选择华为云 AgentArts（后端桥接）。")
                    webbrowser.open(url)
            except (httpx.HTTPError, ValueError, OSError, TypeError, KeyError):
                print("页面或运行时校验失败。")
            finally:
                if check or not verified.is_set():
                    server.should_exit = True

        thread = threading.Thread(target=ready, daemon=True)
        thread.start()
        try:
            server.run(sockets=[sock])
        finally:
            thread.join(timeout=1)
        require(verified.is_set(), "startup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["local", "remote", "bridge"])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    if args.mode == "local":
        for name in list(os.environ):
            if name.startswith(("AGENTARTS_", "BREAKPOINT_")):
                del os.environ[name]
    try:
        run(args.mode, args.check)
    except (httpx.HTTPError, OSError, ValueError, KeyError, TypeError):
        raise SystemExit(
            "演示预检失败。请检查构建、端口和服务版本。可另选本机实算或归档报告。"
        ) from None
