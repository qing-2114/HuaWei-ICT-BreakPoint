# BreakPoint 方案完成度验收与 AgentArts 部署说明

## 1. 华为云 AgentArts 实机核验与 `v1.1.0` 发布记录（2026-12-13 · 西南-贵阳一）

在参赛账号（西南-贵阳一 `cn-southwest-2`）对「BreakPoint促销规则审计」（工作流 ID `5b4abd50-1182-4ad6-9bf6-a4b1f0f3008b`）完成全部 6 处核心 Python 节点的 18 项攻击模型升级、双案例实机试运行、`v1.1.0` 版本发布及网页应用更新：

1. **三套知识库状态**：`BreakPoint-A-攻击假设`、`BreakPoint-B-规则术语`、`BreakPoint-C-补丁模板` 均处于 `已启用` 状态。
2. **线上画布 6 个核心节点已与仓库 `agentarts/cloud/code_nodes.py` 字节级同步**：
   - `输入校验与规则拆分`（`node_guard`）、`候选计划与参数校验`（`node_plans`）、`SIM订单模拟`（`node_sim`）、`生成条款差异`（`node_patch`）、`VERIFY基准与两轮复测`（`node_verify`）、`终态校验与审计报告`（`node_report`）。
3. **版本 `v1.1.0` 发布与网页渠道更新**：
   - 版本号：**`v1.1.0`**（版本 ID **`1797104640175`**，发布时间 `2026-12-13 03:44:00`，版本说明：`升级支持全部18项促销攻击模型与两轮累计退货闭环`）。
   - 网页渠道更新：`BreakPoint促销规则审计 -> 渠道管理 -> 分享渠道 -> 网页` 已更新至最新版本 **`1797104640175`**（分发时间 `2026-12-13 03:45:55`，每日限额 100 次调用，当前租户可用，链接 24 小时有效）。
   - 网页入口：`https://SkBCNftV.studio.cn-southwest-2.chat.huaweicloud-agentarts.com/chatworkflow/SkBCNftV`
4. **实机运行核验记录**：
   - **`v1.0.0` 网页端主案例实跑**（`36.02s`）：`completed / passed`，单笔商家亏损 `1200 → 0` 分，模拟峰值 `8764800 → 0` 分，`UX = 0.8 (4/5)`，`BRS = 71.0`，五角色全部 `matched`，三库命中 `A: 5 / B: 5 / C: 5`。
   - **`v1.1.0` 主案例回归试运行**（`46.28s`）：`completed / passed`，`v1 → v2`，`retry_count = 0`，单笔商家亏损 `1200 → 0` 分，套利收益 `3300 → 0` 分，模拟峰值 `8764800 → 0` 分，`UX = 0.8 (4/5)`，`BRS = 71.0`，五角色全部 `matched`。
   - **`v1.1.0` 扩展 18 项攻击 · 两轮累计退货闭环试运行**（`promo-cloud-returns`，`50.64s`）：`completed / passed`，`v1 → v2`（`returns`，残留 `1400` 分）`→ v3`（`cumulative`，残留 `0` 分），`retry_count = 1`，单笔商家亏损 `2600 → 0` 分，套利收益 `5600 → 0` 分，模拟峰值 `14873600 → 0` 分，`UX = 0.8 (4/5)`，五角色全部 `matched`。
5. **平台能力与自定义前端边界实机核实**：
   - **自定义 SPA 静态托管**：AgentArts 控制台无任意 Vite/SPA 静态网站托管入口，`渠道管理 -> 网页` 仅提供平台内置对话/表单式网页应用。
   - **生产 API 路径与计费边界**：发布版本后的「部署智能体」弹窗需配置 MaaS API Key 且提示可能产生运行时及 LTS/AOM/APM 观测费用，本轮按零额外费用原则取消该付费实例部署，因此 `API详情 / 调用路径` 的生产 URL 留空、`观测` 页暂不产生生产调用链（符合控制台提示「观测数据仅在生产环境调用后上报」）。
   - **智能体运行时（`托管与运行 -> 智能体运行时 -> 托管智能体`）**：支持基于 SWR 容器镜像（ARM / x86，控制台显示限时免费）托管自定义容器，入站协议支持 `HTTP / MCP`、认证 `IAM / OAuth 2.0 / API Key / 无认证` 及路由 `/runtimes/{runtime_name}/invocations`。

## 2. 方案任务闭环清单

| 模块 | 核心交付 | 验收状态 |
| --- | --- | --- |
| 18 项攻击覆盖模型与云端画布同步 | `src/breakpoint_mcp/promo.py`、`scenarios.py`、`agentarts/workflow/coverage.py`、`agentarts/cloud/code_nodes.py`（全部 18 项攻击 × 正常/违规/缺失三态 + 两轮累计退货闭环） | 本地全量单测、23 节点回放及华为云 `v1.1.0` 双案例实跑通过 |
| 确定性 MCP 工具与 Streamable HTTP | `src/breakpoint_mcp/server.py`（`stdio` + `streamable-http`）与 `src/breakpoint_api/mcp_http.py`（`POST /mcp` JSON-RPC 2.0 + Bearer 鉴权） | 已通过协议与鉴权自动化测试 |
| 后端桥接、AgentArts 客户端与自定义运行时 | `src/breakpoint_api/main.py`、`orchestrator.py`、`agentarts_client.py`、`presets.py`、`benchmark.py`（`/api/v1/chaos/*`、异步任务、§7.2 评测基准、Studio `x-hw-agentarts-session-id` & SSE、`GET /ping`、`POST /invocations`） | 已通过 304 项 pytest 及实时 TCP/HTTP/SSE 闭环测试 |
| 三栏攻防控制台前端 | `frontend/`（4 种执行通道、13 组预置攻防场景、五角色进度、漏洞/候选分列、MCP 轨迹、两轮补丁 Diff、24h 前后敞口曲线、§7.2 基准面板、MD/JSON/PDF 导出） | 已通过 ESLint 0 警告、Node 单测、Vite 构建及 1366/1920/390 三分辨率 Playwright E2E（12/12） |
| 华为云 AgentArts `v1.1.0` 网页渠道 | 西南-贵阳一 `BreakPoint促销规则审计` `v1.1.0`（`1797104640175`）网页渠道 | 已发布并更新至最新版本，实机跑通主案例与两轮累计退货闭环 |
| 代码零注释与严格规范门禁 | `pyproject.toml` 严格 Ruff、`frontend/eslint.config.js` `local/no-comments`、`tests/test_code_quality.py` 全仓零注释检查 | 0 注释、0 错误、0 警告 |

## 3. 容器化托管与本地启动

1. **本地启动完整三栏控制台 + 桥接 API + MCP**：
   ```bash
   uvicorn frontend.serve:app --host 127.0.0.1 --port 8080
   ```
2. **构建容器镜像托管至 AgentArts「智能体运行时」（限时免费）**：
   ```bash
   docker buildx build --platform linux/arm64 -t swr.cn-southwest-2.myhuaweicloud.com/<namespace>/breakpoint:v1 --push .
   ```
   在 AgentArts `托管与运行 -> 智能体运行时 -> 托管智能体` 选择该镜像、端口 `8080`、入站协议 `HTTP` 或 `MCP` 即可托管。
3. **连接已部署生产实例的 AgentArts 工作流**：在本地 `.env`（已 `.gitignore`，不入库）填入 `AGENTARTS_RUNTIME_URL`、`AGENTARTS_WORKFLOW_VERSION`、`AGENTARTS_API_KEY`，前端选择「华为云 AgentArts（后端桥接）」即可异步调用。
