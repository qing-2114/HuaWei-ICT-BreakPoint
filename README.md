# BreakPoint · 商业规则混沌免疫场

BreakPoint is a deterministic multi-agent promotion-rule attack, patch-generation, and bounded-retest verification system designed for Huawei Cloud AgentArts.

BreakPoint 是面向华为云 AgentArts 的电商促销规则多 Agent 攻防验证系统，实现「结构化解析 → 18 项策略对抗攻击 → 确定性 MCP 算账与敞口模拟 → 风险裁决与 BRS 评分 → 最小补丁 Diff → 两轮有界回归复测（含正常用户 UX Preservation Score ≥ 0.80）」完整闭环。

## Architecture & AgentArts Integration

- **Deterministic MCP Server (`src/breakpoint_mcp/`)**: 4 deterministic tools (`simulate_promo_exploit`, `estimate_financial_exposure`, `verify_rule_patch`, `calculate_risk_metrics`) supporting integer cents, basis points, all 18 attack/state scenarios, and both `stdio` and `streamable-http` transports.
- **Backend Bridge & AgentArts Custom Runtime (`src/breakpoint_api/`)**:
  - Chaos workflow API: `POST /api/v1/chaos/attack`, `POST /api/v1/chaos/retest`, async jobs `POST /api/v1/chaos/jobs/{attack|retest}` + `GET /api/v1/chaos/jobs/{job_id}`, `GET /api/v1/chaos/presets`, `GET /api/v1/chaos/runtime/status`.
  - Backward-compatible v1 calculation API: `GET /health`, `POST /v1/attacks`, `POST /v1/retests`.
  - Huawei Cloud AgentArts Custom Runtime (`AgentRun`) protocol: `GET /ping`, `POST /invocations` (JSON & SSE `workflow_finished`).
  - Streamable HTTP MCP JSON-RPC 2.0 endpoint: `POST /mcp`.
  - Server-side AgentArts `InvokeRuntime` client (`src/breakpoint_api/agentarts_client.py`): secrets stay strictly on the server (`.env`), never exposed to the browser.
- **3-Column Command Center (`frontend/`)**: Vite + vanilla ES modules console supporting 4 execution modes (Local Real MCP Workflow, Huawei Cloud AgentArts Bridge, Sync v1 API, Offline Mock), 13 built-in attack/failure presets, 5-agent stage tracking, separated verified vulnerabilities vs candidates, expandable MCP proof traces, 2-round patch Diff & retest, 24h before/after exposure curves, and Markdown / JSON / Print-PDF export.
- **AgentArts Workflow & Knowledge Bases (`agentarts/`)**: 5 agent schemas & prompts, 3 isolated knowledge bases (KB-A/B/C), 23-node cloud workflow manifest & SHA-256 snapshot verifier.

## Quick Start

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
cp .env.example .env
cd frontend && npm ci && npm run build && cd ..
uvicorn frontend.serve:app --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` for the full 3-column console, or `/docs` for OpenAPI documentation.

Run MCP server over Streamable HTTP:

```bash
BREAKPOINT_MCP_TRANSPORT=streamable-http BREAKPOINT_MCP_HOST=0.0.0.0 BREAKPOINT_MCP_PORT=8001 breakpoint-mcp
```

Build ARM64 container for Huawei Cloud AgentArts Custom Runtime (port `8080`, `/ping` + `/invocations` + `/mcp` + `/`):

```bash
docker buildx build --platform linux/arm64 -t breakpoint-chaos:v1 .
```

## Full Verification & Strict Quality Gate

All source files enforce **zero comments** and strict lint rules:

```bash
ruff check src tests agentarts
ruff format --check src tests agentarts
python -B -m compileall -q src tests agentarts
python -B -m pytest -q
PYTHONPATH=src python -B agentarts/scripts/run_all_checks.py
PYTHONPATH=src python -B agentarts/scripts/check_v1.py
python -B agentarts/cloud/snapshot.py
node agentarts/scripts/check_frontend.mjs
cd frontend && npm run check
```

See [`docs/deployment_and_acceptance.md`](docs/deployment_and_acceptance.md), [`docs/BreakPoint_商业规则混沌免疫场_方案说明.md`](docs/BreakPoint_商业规则混沌免疫场_方案说明.md), and [`docs/三人分工安排.md`](docs/三人分工安排.md) for full task closure, AgentArts deployment boundaries, and acceptance details.
