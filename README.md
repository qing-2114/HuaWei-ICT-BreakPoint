# BreakPoint · 商业规则混沌免疫场

一件 100 元的凑单商品退了，原来的满减、会员折扣和直播券该怎么算？BreakPoint 在活动上线前用合成订单验证促销规则，找出可能导致亏损的条款，再用原订单复测修改效果。

## 宣传片与初赛演示

| 六幕动画宣传片 · 01:50 | 初赛演示视频 · 04:17 |
| --- | --- |
| [![下载无旁白宣传片，BreakPoint 与华为云 AgentArts 片头](docs/images/trailer-v152.jpg)](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/releases/download/v1.5.2/BreakPoint-v1.5.2-trailer-1080p60.mp4) | [![下载初赛演示视频，查看 AgentArts 如何解析四条促销规则](docs/images/agentarts-demo-v152.jpg)](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/releases/download/v1.5.2/BreakPoint-v1.5.2-demo-zh.mp4) |
| 从 R4 部分退货条款出发，看红军测试、蓝军修补与复测。全片无旁白，1080p / 60 fps。 | 跟随一笔订单核对退款，再看分批退货的两轮修补。蓝白版，云健中文旁白与字幕，1080p / 30 fps。 |
| **[下载配乐版](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/releases/download/v1.5.2/BreakPoint-v1.5.2-trailer-1080p60.mp4)** · [静音版](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/releases/download/v1.5.2/BreakPoint-v1.5.2-trailer-silent-1080p60.mp4) · [动画工程](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/releases/download/v1.5.2/BreakPoint-v1.5.2-trailer-source.zip) | **[下载初赛演示视频](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/releases/download/v1.5.2/BreakPoint-v1.5.2-demo-zh.mp4)** · [章节与实测结果](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/releases/tag/v1.5.2) |

**演示视频导航**　00:36 AgentArts 编排 · 01:25 退款核算 · 02:51 分批退货 · 03:35 风险评分与报告导出

**v1.5.2 交付**　[验收总表](docs/delivery_v152.md) · [方案与架构](docs/BreakPoint_商业规则混沌免疫场_方案说明.md) · [独立模型复核与真实语料](docs/model_review.md)。[五次真实模型试运行](docs/delivery_v152.md#云端五角色复测)包括主例复跑、高成本转人工、分批退货及最低实付。另见[扩展画布的真实条款拟稿及退回原因](docs/model_review.md#扩展画布中的五项真实决策)。公网指挥台在两个时段通过 24 和 30 组本机采样。北京四的 Linux 客户端调整测试时限后完成[三轮跨区复测](docs/delivery_v152.md#跨区客户端)。

BreakPoint is a deterministic multi-agent promotion-rule attack, patch-generation, and bounded-retest verification system designed for Huawei Cloud AgentArts.

BreakPoint 是面向华为云 AgentArts 的电商促销规则多 Agent 攻防验证系统，实现「结构化解析 → 18 项策略对抗攻击 → 确定性 MCP 算账与敞口模拟 → 风险裁决与 BRS 评分 → 最小补丁 Diff → 两轮有界回归复测（含正常用户 UX Preservation Score ≥ 0.80）」完整闭环。

[迭代与验收记录](docs/iteration_log.md)提供 37 组公开回归、离线交互报告生成和三库路由复验方法。[v1.5.2 生产联调记录](docs/review_v1.5.2.md)包含 5 组实际云端工作流结果和 35 条独立 MCP 回执。临时部署及供应商鉴权已撤下。默认本机演示无需密钥。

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

### v1.5.2 离线复验

在项目 Python 环境执行以下命令，打开生成的 HTML 可核对每轮补丁和工具回执。仅用随仓库提供的合成案例与脱敏归档，无需云端访问。

```bash
python -m tools.production_audit --html /tmp/breakpoint-152.html  # 已有同名文件时请改用新文件名
```

### v1.5.1 历史验收范围

2026-12-13，工作流、云指挥台和独立 MCP 服务均为 v1.5.1。两个已有运行时使用同一镜像。工作流已发布，生产 API 尚未部署。演示选择指挥台默认通道，计算在容器内完成。

合成主例按 BRS-1.0 从 48.55 降到 10，商家单笔亏损从 12 元降到 0，正常样本保留 4/5。24 小时模拟敞口峰值从 87,648 元降到 0。37 组画布首次运行符合预期，包含转人工、输入拒绝和两轮后仍有残留的样本。

[审查报告](docs/review_v1.5.1.md) · [优化及签收条件](docs/optimization_v1.5.1.md) · [18 项验收矩阵](docs/acceptance_matrix_18.md) · [部署记录](docs/deployment_and_acceptance.md)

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

### 现场演示与公网验收

完成前端构建后，在本机私有 `.env` 设置 `BREAKPOINT_CONSOLE_URL`。双击根目录的「现场演示.command」或运行 `.venv/bin/python -m tools.demo remote`。启动前核对指挥台版本、入口和 JS/CSS 摘要，使用随机回环端口。默认通道在华为云容器内计算。远端预检失败时，按 L 可明确选择隔离的本机计算，已提交的请求不会自动重发。按 Control-C 结束。

`python -m tools.demo local --check` 核验本机模式，`remote --check` 核验公网容器，`bridge --check` 另要求工作流与独立 MCP 均已配置。后者仅代表配置可用，实际模型调用需要选择桥接通道。对导出为环境变量的公网入口运行 `python -m tools.demo_probe --business --count 3 --interval 10`，首尾以合成订单核验容器内 MCP、跨会话拒绝与复测幂等，中间检查版本和静态资源。每行记录一个采样点，任一失败则退出码非零。独立验收机可在同一版本执行上述探针，无需开发机代理。
