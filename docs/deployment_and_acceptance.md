# BreakPoint 方案完成度验收与 AgentArts 部署说明

[跨区访问及云端复测](delivery_v152.md)分别记录 Linux 客户端直连指挥台与 AgentArts 五次同模型试运行。另用[扩展画布](model_review.md#扩展画布中的五项真实决策)检验限购单位、退款和业务处置。两张独立草稿仅处理合成输入，未发布。现场展示若查阅旧生产回执，按当次请求编号核对。

## v1.5.2 现场操作

1. 以 [README](../README.md) 完成构建。私有环境中的 BREAKPOINT_CONSOLE_URL 指向华为云指挥台 HTTPS 运行时。双击「现场演示.command」启动随机回环端口，或执行 `python -m tools.demo remote --check`。地址、密钥和原生回导文件不得提交仓库。
2. 选择默认通道，在云指挥台容器内执行合成主例，确认 48.55 → 10、4/5 和一轮通过，再运行分批退货两轮。导出前核对版本、场景编号和来源。采样结果见[本轮记录](delivery_v152.md)。
3. 如果页面摘要、后端版本或通道配置不符，停止该通道。已提交任务只查原编号。可明确选择 L 启用隔离的本机计算，或打开联调归档。演示结束按 Control-C。
4. 生产模型通道使用受控的临时部署、服务端凭证和独立 MCP。完成后撤销工作流临时实例及供应商鉴权，确认 DEW、工作负载身份和原有两个运行时的状态。

## 2026-12-13 · v1.5.2 发布记录

[联调验收与撤销记录](review_v1.5.2.md)包含新版本镜像、工作流和五组实测。当前保留原指挥台、独立 MCP 及已提交画布。临时生产工作流已撤下，模型供应商凭证已移除。以下仅为历史记录。

## 2026-12-13 · v1.5.1 发布记录

代码 [2f471c6](https://github.com/qing-2114/HuaWei-ICT-BreakPoint/commit/2f471c6e16fd25783271a7810a53de953071cf26)。复用原构建任务 20261213.11，原指挥台与独立 MCP 均更新至同一 v1.5.1 镜像，状态正常。新会话确认服务版本和三项静态资源摘要。四工具在资产调试页分别验证。

18:45:27 保存的画布经回导核对后完成 37 组首次试运行和 6 次复跑，19:09:29 发布，未勾选同步部署。生产渠道仍提示“部署成功后查看”。显式选择云通道得到 HTTP 200、业务 failed、AGENTARTS_NOT_CONFIGURED、can_retest=false。未自动切换通道。

复验时先核对运行时版本、画布回导和知识库版本，再按[当前矩阵](acceptance_matrix_18.md)归档首次响应与复跑。回滚须核对工作流和两个镜像各自的上一版本，重新核验主例和两个成本边界。先前版本并非始终同步。历史记录仅适用于对应发布。

[报告](review_v1.5.1.md) · [生产签收条件](optimization_v1.5.1.md)

## v1.5.0 验收口径

线上 B 库更新为 v1.1，B01–B05 适用于 Parser/Judge。原文件已备份，切换后仅保留新版索引。语义召回可能包含无关卡片，仅作提示。下文 v1.4 及更早版本的命中记录和评分为历史值。

- 部分退款按整数分区分实退、实付分摊与保留商品重算。主例分别为 10000、6700、8800。两项差额不可累加。留存成本 18000，净额 16800，亏损 1200。未扣回优惠的超额退款还需存在会计亏损才可确认为该类高风险。
- BRS-1.0 的来源为 `normalized_deterministic`。资金敞口按模拟峰值占预算百分比取整，可利用性按 30 加每个确认计划 35，影响范围按 25 加每个计划 15，以上均封顶 100。可信度为 90。无残留时后三项取 0、10、40。权重依次为 35%、25%、20%、20%。复测以残留计划替换原确认计划，主例 48.55 → 10。未确认不计分，版本和口径不一致不比较。旧版离线协议的演示分只用于兼容校验。
- 逐步舍入实付减最终一次舍入实付，正数为用户多付，负数为少付。绝对偏差严格大于容差才标记超限。
- 画布试运行、离线桥接回放、已部署指挥台和生产工作流 API 分开验收。试运行输出的业务结论须与输入、逐轮计划和复算结果核对。

## 2026-12-13 · v1.4.0 发布与桥接修订

[37 组验收记录](acceptance_matrix_18.md)对应主线 `e03b3bf`。合成数据，北京时间。两项 P0 原反例已关闭。限用次数和限购件数分别计量。预算或赠品门槛冲突时不自动复测。

| 层级 | 观测 | 签收范围 |
|---|---|---|
| 工作流 | 16:19:18 保存，16:27:50 发布。私有导出对齐 23 个节点业务字段、13 个 Python 摘要，未比较资源绑定 | 37 次发布后试运行，主例 A/B/C 各命中 5 条。线上术语库 B01–B05 仍为 v1.0 Judge，本地 v1.1 为 Parser/Judge |
| 指挥台 | CodeArts 第 7 次构建生成 v1.4.0。两个原实例均正常。页面经本机代理补会话头，HTML、JS、CSS 与本地构建一致。主例 JSON 与 Markdown 同场景，模拟峰值 8764800 → 0 分，正常样本 4/5 | 容器内计算。15 个预置样例共 37 项发现，17 项确认，证据完整和复算各 17/17。可修补 12 例中通过 11 例 |
| 独立 MCP | 资产调试分别核对模拟、验证、敞口与评分。主例实付 26800、退款 10000、净收 16800、会计亏损 1200、套利收益 3300 分 | 未证明画布调用该服务。画布运行内联 Python |
| 生产 API | 选择云工作流通道，HTTP 200，业务状态 failed，AGENTARTS_NOT_CONFIGURED，禁止复测，未回退 | B04 阻断。首次部署需独立运行时，API Key 由 DEW 按需计费，按零新增付费要求取消。未开通额外资源。参见[工作流发布说明](https://support.huaweicloud.com/lowcode-agentarts/agentarts_05_0053.html) |

将控制台实际输出离线送入桥接时，主例整数评分 71 与复算值 71.0 因 JSON 表示差异被判证据冲突。桥接修订仅允许指定评分和比例与复算浮点值精确相等的整数。金额、数量、布尔值和其他字段仍严格校验。修订后同一主例恢复通过，限次及预算冲突对照仍需复核。此检查未调用生产工作流 API。

B05 已补齐新版矩阵在线摘要。仍缺全部逐计划画布原文、跨设备关联、远程超时与断流、重试上限及同次生产 Trace。发布历史中的 v1.3.1 画布和 v1.3.0 镜像未包含本次两项 P0 修复，不能作为已通过验收的回退版本。

## 历史记录 · v1.3.1 工作流与 v1.3.0 运行时 · 2026-12-13

西南-贵阳一，北京时间。[18 项验收矩阵](acceptance_matrix_18.md)列出控制台各场景试运行时间、业务结果和缺项。所有订单均为合成数据。

| 对象 | 已验证 | 限制与回退 |
|---|---|---|
| 低代码画布 | 14:46:51 发布 v1.3.0。修订最低实付投票后 15:05:59 发布 v1.3.1。发布前原生导出分别与 `733abdb`、`04aeb55` 的 23 个节点业务字段和 13 个 Python 摘要一致 | 排除资源绑定。最新版本只回归 3 组。回退 v1.3.0 会恢复最低实付投票冲突 |
| CodeArts 与 SWR | 第 5 次构建拉取源码失败，第 6 次以 `733abdb` 构建成功。14:53:12 生成 v1.3.0 镜像 | 工作流修订仅涉及画布、测试和说明。保留旧镜像和原运行时版本 |
| 自研三栏指挥台 | 14:54:22 更新原实例。经本机代理补充会话头，页面及 JS、CSS 与本地构建逐字节一致，完成主例与云端基准 | 当前使用容器内计算。直接用浏览器打开运行时缺会话头，返回 400。原镜像 v1.2.2 |
| 独立 MCP | 14:55:25 更新原实例。已在资产调试调用四个工具，另测无凭证拒绝 | 画布仍用内联 Python。远端超时、断流、重试上限尚未联验。原镜像 v1.2.1 |

**外部访问**　平台网页渠道提示部署成功后才能查看，旧分享页显示会话过期。参见[工作流发布说明](https://support.huaweicloud.com/lowcode-agentarts/agentarts_05_0053.html)。自研页面运行时按[自定义路径调用说明](https://support.huaweicloud.com/highcode-agentarts/agentarts_10_131.html)传递 `X-Hw-Agentarts-Session-Id`。尚未配置生产工作流调用地址和鉴权，未验证其他设备经自研页面调用工作流、远端 MCP 并导出同一报告。未新建付费实例。

## v1.3.0 桥接契约

浏览器对照提交的场景类型、规则原文、业务参数、随机种子和合成状态校验可复测快照。逐计划检查主商品单价与成本，成本按单价乘成本基点除以 10000 后半入到分。边界探针使用计划指定的单价。敞口输入核对预计单量、预算上限与随机种子。Custom Runtime、桥接和前端需配套升级。任一输入错配、BRS 分项矛盾、`review_role` 非空或画布角色未全部匹配时，停止签收通过结论。

复测客户端应原样提交 `attack_snapshot_id`、`target_round`、`suggestion_id`、`suggestion_version` 及条款。仅原样重试复用幂等键。复测结果的 `blue_patches` 只包含本轮实测条款，下一轮提交 `next_patches`，低 UX 终态禁止开启新一轮。冲突返回 HTTP 409，快照过期需重新攻击。服务端快照与幂等记录目前仅限单进程内存。旧画布缺少逐计划验证输入或执行参数时需复核，部署时要配套更新画布和桥接。回退用匹配的 v1.2.0 画布与 `d924bd3`，并重新建立快照。

## 1. 华为云 AgentArts 实机核验与 `v1.2.0` 发布记录（2026-12-13 · 西南-贵阳一）

在参赛账号（西南-贵阳一 `cn-southwest-2`）对「BreakPoint促销规则审计」（工作流 ID `5b4abd50-1182-4ad6-9bf6-a4b1f0f3008b`）完成了 `v1.2.0` 升级：同步全部 10 处变更的 Python Code 节点与 3 处更新的 LLM 系统提示词，完成 3 组关键场景实机试运行、正式发布 `v1.2.0` 并更新网页应用渠道。

1. **三套知识库状态**：`BreakPoint-A-攻击假设`、`BreakPoint-B-规则术语`、`BreakPoint-C-补丁模板` 均处于 `已启用` 状态。
2. **当时的线上画布节点与 `d924bd3` 中的 `agentarts/cloud/workflow.json` 字节级同步（23 节点 / 13 个 Python 摘要一致）**：
   - 更新的 10 个 Python Code 节点：`node_guard`、`node_plans`、`node_sim`、`node_risk`、`node_verdict`、`node_scope`、`node_patch`、`node_verify`、`node_compare`、`node_report`。
   - 更新的 3 个 LLM 系统提示词：`node_judge`（支持按序返回 `evidences` 中全部合格 `plan_id`）、`node_blue`（按 `{plan_id, rule_id}` 列表精确声明目标）、`node_retest`。
3. **版本 `v1.2.0` 发布与网页渠道更新**：
   - 最新正式版本：**`v1.2.0`**（版本 ID **`1797135978411`**，发布时间 `2026-12-13 12:26:18`，版本说明：`P0-01 multi-vuln closure, P0-02 evidence request, P1-01 boundary floor & ratios fix, P1-02 24h exposure curves`；历史版本 `v1.1.0` ID `1797104640175` 保留可溯源）。
   - 网页渠道更新：`BreakPoint促销规则审计 -> 渠道管理 -> 分享渠道 -> 网页` 已更新并生效至最新版本 **`1797135978411`**（分发时间 `2026-12-13 12:27:02`）。
   - 网页入口：`https://SkBCNftV.studio.cn-southwest-2.chat.huaweicloud-agentarts.com/chatworkflow/SkBCNftV`
4. **华为云 `v1.2.0` 在线试运行实测记录**：
   - **`promo-mixed-check`（P0-01 多漏洞联合闭环 · `46.10s`）**：`status = completed`、`retest_status = passed`、`error = null`；同时证实并闭环 2 个漏洞（`user_R3`、`stock_R4`），每条漏洞均含完整 `evidence.request`；生成 2 条补丁；输出完整 24 点前后逐小时模拟敞口曲线（`hourly_loss_curve_before`: `[1278800, ..., 24435200]`，`hourly_loss_curve_after`: 24 个 `0`）。
   - **`promo-mixed-no-stock`（P0-01 删去库存状态对照 · `1.02min`）**：`status = needs_review`、`retest_status = not_run`、`error = {"code": "UNVERIFIED_RISK"}`；`vulnerabilities = ["user_R3"]`（含 `evidence.request`），`candidates = ["stock_R4"]`（`missing_evidence_code = "STOCK_STATE"`），24 点补丁前曲线完整，绝不伪造缺失库存证据。
   - **主案例回归（`43.92s`）**：`status = completed`、`retest_status = passed`、`error = null`；漏洞 `refund` 含完整 `evidence.request`；24 点前后敞口曲线完整（`[458700, ..., 8764800]` → 24 个 `0`）。
   - **历史 `v1.1.0` 两轮累计退货实测参考（`50.64s`）**：`promo-cloud-returns` 在线跑通 `v1 → v2 → v3` 两轮闭环（`retry_count = 1`，单笔亏损 `2600 → 0` 分，UX=`0.8 (4/5)`）。
5. **平台能力与边界实机核实**：
   - **自定义 SPA 静态托管**：AgentArts 控制台无任意 Vite/SPA 静态网站托管入口，`渠道管理 -> 网页` 仅提供平台内置对话/表单式网页应用。
   - **生产 API 路径与计费边界**：发布版本时取消勾选「将该版本同步部署至实例」，避免触发付费运行时及 LTS/AOM/APM 观测费用；因此生产 `调用路径` 留空、`观测` 页暂不产生生产调用链。
   - **智能体运行时（`托管与运行 -> 智能体运行时 -> 托管智能体`）**：支持基于 SWR 容器镜像（ARM / x86）托管自定义 HTTP/MCP 容器及 `/runtimes/{runtime_name}/invocations` 路由。

## 2. v1.2.0 历史验收清单

逐项 18 测试点详细矩阵见 [docs/acceptance_matrix_18.md](acceptance_matrix_18.md)。

| 模块 | 核心交付 | 验收状态 |
| --- | --- | --- |
| 18 项攻击覆盖模型与多漏洞联合闭环（P0-01 / P1-01） | `src/breakpoint_mcp/promo.py`、`scenarios.py`（含 `min_paid_cents`/`allow_negative_profit`/`max_rounding_delta_cents` 底线与独立 `rule_violation`）、`agentarts/workflow/coverage.py`（修复 `ratios_bps` `normal_pairs`）、`agentarts/cloud/code_nodes.py`（多漏洞 `d['proofs']` 联合取证/分计划修补/全量防回归复测） | 本地 309 项 pytest、240 项 AgentArts 校验、23 节点回放及华为云 `v1.2.0` 三案例实测通过 |
| 证据完整率与确定性复算双指标（P0-02） | 云端与桥接层完整透传 `plan_id`/`rule_id`/`preconditions`/`steps`/`evidence.request`/`evidence.result`；`benchmark.py::verify_evidence_records` 主动重跑 `simulate_promo_exploit(proof.input)`；4 类篡改反测（缺输入、交换输出、1 分差、改 `rule_id`）全拦；旧版缺输入响应显式标注「缺少复算输入」 | 15 组预置基准双率 `100%`（17/17），反测全绿 |
| 补丁 `plan_id` 绑定与真实复测防伪通过 | `orchestrator.py` 支持 `plan_id` 精确绑定与冲突拦截（`422 PATCH_CONFLICT`）；对无效补丁（如「仅记录日志，不扣回」）真实执行确定性复算并诚实失败；云端补丁未改标注「查看已完成复测」，修改后有输入则重算、缺输入返回 `PATCH_MODIFIED_REQUIRES_RERUN` | `tests/test_chaos_api.py` 全部通过 |
| 24 小时逐小时模拟敞口前后曲线（P1-02） | 云端 `node_report` 与 `orchestrator.py` 输出并校验 24 点 `hourly_loss_curve_before` / `hourly_loss_curve_after`；缺失曲线显式提示不填 Mock | 本地、云端回放、华为云 `v1.2.0` 实测三端一致 |
| 确定性 MCP 工具与 Streamable HTTP | `src/breakpoint_mcp/server.py`（`stdio` + `streamable-http`）与 `src/breakpoint_api/mcp_http.py`（`POST /mcp` JSON-RPC 2.0 + Bearer 鉴权） | 已通过协议与鉴权自动化测试（远端公网托管待后续接入 SWR） |
| 三栏攻防控制台前端 | `frontend/`（4 种通道、15 组预置场景、补丁 `plan_id` 绑定、缺少复算输入告警徽章、查看已完成复测标识、24h 前后曲线、§7.2 证据完整率+复算一致率双指标面板、MD/JSON/PDF 导出） | 已通过 ESLint 0 警告、Node 单测、Vite 构建及 1366/1920/390 三分辨率 Playwright E2E（12/12） |
| 代码零注释与严格规范门禁 | `pyproject.toml` 严格 Ruff、`frontend/eslint.config.js` `local/no-comments`、`tests/test_code_quality.py` 全仓零注释检查 | 0 注释、0 错误、0 警告 |

## 3. 容器化托管与本地启动

1. **本地启动完整三栏控制台 + 桥接 API + MCP**：
   ```bash
   uvicorn frontend.serve:app --host 127.0.0.1 --port 8080
   ```
2. 下列镜像标签 `v1.2.0` 与工作流版本 `1797135978411` 均为历史示例。部署前请替换为本次构建标签和参赛账号实际发布的版本。

   **构建容器镜像托管至 AgentArts「智能体运行时」**：
   ```bash
   docker buildx build --platform linux/arm64 -t swr.cn-southwest-2.myhuaweicloud.com/<namespace>/breakpoint:v1.2.0 --push .
   ```
   在 AgentArts `托管与运行 -> 智能体运行时 -> 托管智能体` 选择该镜像、端口 `8080`、入站协议 `HTTP` 或 `MCP` 即可托管。
3. **连接已部署生产实例的 AgentArts 工作流**：在本地 `.env`（已 `.gitignore`，不入库）填入 `AGENTARTS_RUNTIME_URL`、`AGENTARTS_WORKFLOW_VERSION=1797135978411`、`AGENTARTS_API_KEY`，前端选择「华为云 AgentArts（后端桥接）」即可异步调用。
