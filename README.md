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
- **3-Column Command Center (`frontend/`)**: Vite + vanilla ES modules console supporting 4 execution modes (Local Real MCP Workflow, Huawei Cloud AgentArts Bridge, Sync v1 API, Offline Mock), 15 built-in attack/failure presets, 5-agent stage tracking, separated verified vulnerabilities vs candidates, expandable MCP proof traces, 2-round patch Diff & retest, 24h before/after exposure curves, and Markdown / JSON / Print-PDF export.
- **AgentArts Workflow & Knowledge Bases (`agentarts/`)**: 5 agent schemas & prompts, 3 isolated knowledge bases (KB-A/B/C), 23-node cloud workflow manifest & SHA-256 snapshot verifier.

## 快速启动

在仓库根目录执行以下命令。需要 Python 3.11+ 和兼容 Vite 8 的 Node.js，建议使用 Node.js 22.13（22.x 系列）或 24 LTS。Windows 用户可参考[前端说明](frontend/README.md)。

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
npm --prefix frontend ci
npm --prefix frontend run build
python -m uvicorn frontend.serve:app --host 127.0.0.1 --port 8080
```

打开[本机指挥台](http://127.0.0.1:8080/)，保持默认「攻防工作流（本地真实 MCP）」和空白后端地址。选择「主案例 · 凑单部分退货未重算」，点击「启动攻防」，再点「应用补丁并复测」。本机演示无需华为云凭证。[API 文档](http://127.0.0.1:8080/docs)与前端共用端口。

### 用本机前端连接华为云指挥台容器

已部署 BreakPoint 指挥台运行时的用户可在构建后改用以下命令。将示例中的网关、区域和运行时名称替换为自己的值，也可在仓库根目录的 `.env` 中设置 `BREAKPOINT_CONSOLE_URL`。

```bash
export BREAKPOINT_CONSOLE_URL='https://gateway.region.huaweicloud-agentarts.com/runtimes/console/invocations'
python -m frontend.cloud
```

打开[云端联调入口](http://127.0.0.1:18742/)，后端地址留空。本机提供 `frontend/dist`，代理向指定运行时的 `Latest` 端点转发业务请求并补充会话头。提交的规则和参数会发往云端，请使用合成数据。默认通道中的「本地」指计算在后端进程内执行，此时该进程位于云端容器。

「华为云 AgentArts（后端桥接）」需要后端另行配置工作流地址和凭证。可在当前入口的 `/api/v1/chaos/runtime/status` 查看 `agentarts.configured`。配置检查通过后仍需实际调用验证。详见[四种通道和排查步骤](frontend/README.md)。

### 联调结果与范围

2026-12-13 使用合成订单验证本机服务和 v1.3.0 云端指挥台容器。主案例 BRS 从 71 降至 10，单笔套利收益从 33 元降至 0 元，正常样本保留 4/5。24 小时模拟敞口峰值从 87,648 元降至 0 元，仅反映预置参数下的模拟结果。

15 组基准中，17 条已验证风险的证据均完整且复算一致。12 组可复测案例中 11 组通过，高成本案例两轮后按预期转人工复核。低代码工作流 v1.3.1 已独立发布，本次未验证生产工作流与独立 MCP 服务的串联调用。参见[部署记录](docs/deployment_and_acceptance.md)和[18 项验收矩阵](docs/acceptance_matrix_18.md)。

## MCP 与容器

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
ruff check src tests agentarts frontend/*.py
ruff format --check src tests agentarts frontend/*.py
python -B -m compileall -q src tests agentarts
python -B -m pytest -q
PYTHONPATH=src python -B agentarts/scripts/run_all_checks.py
PYTHONPATH=src python -B agentarts/scripts/check_v1.py
python -B agentarts/cloud/snapshot.py
node agentarts/scripts/check_frontend.mjs
cd frontend && npm run check
```

See [`docs/deployment_and_acceptance.md`](docs/deployment_and_acceptance.md), [`docs/BreakPoint_商业规则混沌免疫场_方案说明.md`](docs/BreakPoint_商业规则混沌免疫场_方案说明.md), and [`docs/三人分工安排.md`](docs/三人分工安排.md) for full task closure, AgentArts deployment boundaries, and acceptance details.
