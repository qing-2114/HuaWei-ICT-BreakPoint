import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

from breakpoint_api.release import VERSION
from frontend.cloud import RUNTIME

ROOT = Path(__file__).resolve().parents[1]
API = "api/v1/chaos/"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def inspect_console(client, *, business=False):
    def read(path, **kwargs):
        response = client.request("POST" if "json" in kwargs else "GET", path, **kwargs)
        require(response.status_code == 200, f"HTTP {response.status_code}")
        return response

    info = read(API + "runtime/status").json()
    require(info["release_version"] == VERSION and info["local_mcp"]["ready"] is True, "version")
    page = read("index.html").content
    assets = re.findall(rb'"\./(assets/[\w.-]+\.(?:js|css))"', page)
    require(len(set(assets)) >= 2 and b"BreakPoint" in page, "assets")
    parts = {"index.html": page, **{name.decode(): read(name.decode()).content for name in assets}}
    result = {
        "version": VERSION,
        "assets": {name: hashlib.sha256(data).hexdigest() for name, data in parts.items()},
        "bridge_configured": info["agentarts"]["configured"],
    }
    if not business:
        return result
    query = json.loads((ROOT / "tools/cases_v151.json").read_text())["01+04"]["query"]
    attack = read(API + "attack", json=query["request"]).json()
    require(attack["source"] == "LOCAL_REAL_MCP" and attack["can_retest"], "source")
    require(attack["max_loss_before_cents"] == 8764800, "exposure")
    payload = {
        "scenario_id": attack["scenario_id"],
        "attack_snapshot_id": attack["attack_snapshot_id"],
        "original_rule_version": "v1",
        "patches": attack["blue_patches"],
        "random_seed": query["request"]["random_seed"],
        "idempotency_key": secrets.token_hex(16),
    }
    path = API + "retest"
    other = client.post(path, json=payload, headers={"X-Caller-Scope": secrets.token_hex(14)})
    require(other.status_code == 404, "scope")
    retest = read(path, json=payload).json()
    require(retest == read(path, json=payload).json(), "idempotency")
    require(retest["retest_status"] == "passed" and retest["rule_version"] == "v2", "retest")
    require(retest["max_loss_after_cents"] == 0 and retest["ux_preservation_score"] == 0.8, "ux")
    result.update(source=attack["source"], isolated=404, replay=True, retest="passed", ux=0.8)
    return result


def probe(url, business=False):
    require(RUNTIME.fullmatch(url), "runtime URL")
    headers = {
        "X-Hw-Agentarts-Session-Id": "bp-" + secrets.token_hex(14),
        "X-Caller-Scope": secrets.token_hex(14),
    }
    if key := os.getenv("BREAKPOINT_CONSOLE_KEY"):
        headers["X-BreakPoint-Access"] = key
    with httpx.Client(
        base_url=url.partition("?")[0].rstrip("/") + "/",
        headers=headers,
        params={"endpoint": "Latest"},
        trust_env=False,
        timeout=25,
    ) as client:
        return inspect_console(client, business=business)


def monitor(url, count, interval, business):
    failed = 0
    reference = None
    for index in range(count):
        if index:
            time.sleep(interval)
        row = {"sample": index + 1, "utc": datetime.now(UTC).isoformat(), "os": platform.system()}
        start = time.monotonic()
        try:
            result = probe(url, business and index in {0, count - 1})
            reference = reference or result["assets"]
            require(result["assets"] == reference, "asset drift")
            row.update(ok=True, **result)
        except (httpx.HTTPError, ValueError, KeyError, TypeError, OSError) as exc:
            failed += 1
            row.update(ok=False, error=type(exc).__name__)
        row["ms"] = round((time.monotonic() - start) * 1000)
        print(json.dumps(row), flush=True)
    return failed


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--business", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.count <= 120 or not 5 <= args.interval <= 3600:
        parser.error("count 1..120, interval 5..3600")
    raise SystemExit(
        int(
            bool(
                monitor(
                    os.getenv("BREAKPOINT_CONSOLE_URL", "").strip(),
                    args.count,
                    args.interval,
                    args.business,
                )
            )
        )
    )
