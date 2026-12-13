# T4.1 · AgentArts 发布核验与联调交接

## 当前交付 · v1.5.1

画布已发布，两个已有运行时均正常。用[画布记录](../cloud/README.md)核对 37 组首跑。资产调试核实四工具。B04 仍缺生产调用路径与同一请求的远程 MCP 轨迹，交付条件见[方案对照](reports/solution_audit.md)。

## 历史交接范围

目标区域为华为云西南-贵阳一。Roxy 负责画布配置、角色输出和证据核验，清负责计算引擎、后端、凭证和运行时调用，顺负责自研界面及部署。AgentArts 网页仅作智能体入口或备用演示，不替代顺的自研控制台。

| 范围 | 当时状态与依据 |
| --- | --- |
| 历史预检及调用详情 | 已配置、已控制台实测。[预检记录](../precheck/runs.json)中 mixed、explicit 为 needs_review，invalid 为 failed。预检工作流仍为开发中、未提交 |
| 三库独立命中测试 | 已配置、已控制台实测。[三库转录](kb_console_check.md)仅覆盖知识库管理页 |
| 故障注入和异常路由 | 已本地离线替身验证，标记 `LOCAL_TEST_HARNESS_ONLY`。见[覆盖矩阵](reports/gate_3.md) |
| 默认流程、正式样本与四工具 | 已本地真实 MCP 引擎验证，标记 `LOCAL_REAL_MCP`。五角色使用本地策略，调用清的 Python 函数。已本地自动化验证金额、模拟敞口、UX 和指标映射 |
| 浏览器契约 | 现有 /v1 计算接口与五套工作流提案分开回放。工作流桥接待与清联调。详见[方案对照](reports/solution_audit.md) |
| 独立画布 | [v1.0.0 试运行记录](../cloud/README.md)覆盖五个模型核对、三库和沙箱内计算。完整角色契约、远程工具、Trace 导出与部署访问待华为云控制台实测 |

从仓库根目录执行以下命令。前三条使用 Python 3.9+ 标准库，最后一条使用 Node 单独复查顺的接口。完整检查记录见[阶段 4](reports/gate_4.md)。

~~~sh
python3 agentarts/precheck/check.py
PYTHONPATH=src python3 agentarts/scripts/run_all_checks.py
PYTHONPATH=src python3 agentarts/workflow/offline_runner.py
node agentarts/scripts/check_frontend.mjs
~~~

## Roxy 的发布核验单

以下清单面向完整蓝图，未覆盖部分待控制台实测。既有平台链接是历史核对依据，请按参赛账号实际入口、版本与费用重新确认。

- [ ] 确认区域、项目、工作空间与授权范围。记录模型可用性、CU、知识库空间、额度、费用和到期时间。预检时的限额体验与创建三库前的套餐信息均是历史记录。
- [ ] 保留「BreakPoint规则预检」原稿，在「开发中心 → 智能体管理 → 工作流」另建隔离草稿。参照[节点手册](../workflow/workflow_blueprint.md)、[绑定表](../workflow/workflow_spec.json)和[平台矩阵](agentarts_capability_matrix.md)逐项验证。编排规格和卡片 JSONL 均不可直接作为工作流 DSL 导入。
- [ ] 先验证 `scenario_id`、`rule_version` 和 Object 型 `request`。若对象受限，测试单一 String 型 `payload`。记录实际采用的入口和解析失败分支。逐角色核对 `system.txt`、`input.flat.json`、`output.flat.json` 的粘贴长度、嵌套数组、`raw_output` 和严格 JSON 校验，保留脱敏输入输出。
- [ ] 核验 Parser 对实名认证条款、未约定退款处理、混入无关指令和无促销文本的真实模型响应。确认拒绝后没有工具调用，模拟参数和证据只能来自预定来源。
- [ ] 将 `BreakPoint-B-规则术语` 的检索结果同时交给 Parser 和 Judge，`BreakPoint-A-攻击假设` 交给 Red，`BreakPoint-C-补丁模板` 交给 Blue。以原文、缺项、退款主题、空召回和跨库负例检查卡片 ID、来源、正文、版本与去重。记录实际 Top K 和过滤前后分值。历史独立查询的 A03、C03 均排第四，C03 显示 0.00。
- [ ] 与清核实测试端点、协议、网络可达性、认证、工具版本与超时。将四个工具的真实节点调用逐项对照下方本地基准。验证控制台对布尔、整数分、基点、缺省字段和嵌套对象的传递，确认平台未重排优惠或给关闭的预算插入空值。
- [ ] 在平台核对候选、确认、失败三条出口，特别验证 Judge 前工具失败时保留 Red 原计划。模拟超时、断连、鉴权拒绝、畸形响应、证据错配和模型输出异常，检查无伪造金额、补丁或通过结论。记录[回归集](../benchmarks/attack_regression_suite.json)的实际偏差。
- [ ] 记录正式基准版本及摘要，逐样本比对平台输入与保留数。核验首轮通过、两轮耗尽、低 UX 立即停止、第二轮中断与旧指标清空。二轮才通过等受控故障情形须注明注入来源。核对计数不超过两轮，逐轮关联 Blue、工具、Retest、Decision 的输入输出及补丁版本。
- [ ] 若平台循环或工具直连受限，由清验证分段续接。核对授权主体、同场景并发、重放、错误版本、错误种子和变更成本快照的拒绝结果，并确认不会重新获得两轮额度。
- [ ] 准备发布前核对授权和费用。参照[发布并部署工作流](https://support.huaweicloud.com/lowcode-agentarts/agentarts_05_0053.html)与[认证鉴权](https://support.huaweicloud.com/api-agentarts/agentarts_07_0005.html)，确认首次部署的入站认证、后续更改限制及「部署至实例」选项。试运行满足目标后提交核准版本，记录 Git 修订、角色包、知识库、工具版本和实例。
- [ ] 从「托管与运行 → 智能体运行时」核对实际部署。在「渠道管理 → 调用方式 → 查看 API」核对调用地址与参数。由清执行服务端授权与拒绝请求，验证 SSE 成功终态、断流和异常转换。关联同场景的云端 Trace、工具证据和业务终态。
- [ ] 如需备用网页，在分享授权范围内核实渠道、租户、限额和发布版本。分别用授权演示设备和无权限身份核对访问结果。按[网页渠道说明](https://support.huaweicloud.com/lowcode-agentarts/agentarts_05_0053.html)的历史记录核实链接自发布或重新生成起 24 小时有效、应用每日默认 100 次、单用户每日最多 100 次及应用总额限制。复核应用日限额是否仍可设置 0–10000 或用 -1 取消总额限制，以及网页托管沙箱日志可见性。记录实际期限和旧链接失效情况，避免通过耗尽额度测试。
- [ ] 按[证据留存模板](evidence/README.md)管理脱敏截图、调用详情、版本、失败样本、保留期限与访问权限。若无法导出 Trace，说明缺项并记录受控替代证据。与顺核验同场景页签、风险卡、补丁、模拟声明及导出，验证失败时的展示。

## 给清的联调包

### 入口和版本

[JSON Schema](../contracts/breakpoint.schema.json) 的 `#/$defs/` 按入口命名。参考[字段说明](../contracts/README.md)、[契约正例](../contracts/examples/positive.json)、[反例](../contracts/examples/negative.json)和[待三方确认项](sync_requests.md)。角色与工具的单项样例用于独立契约检查，不要拼成一份执行记录。端到端核对使用默认运行器及文末五套联调样例。

清当前提供 `POST /v1/attacks` 和 `POST /v1/retests` 两个计算接口。下表为拟由桥接层实现的工作流入口。[api.py](../workflow/api.py) 只在本地生成响应，未部署 HTTP 路由。

| 入口 | 契约 | 最小联调操作 |
| --- | --- | --- |
| POST /api/v1/chaos/attack | attack_request → attack_response | 取[主案例](../benchmarks/main_case.json)的场景类型、原文、业务参数和种子。清分配场景与原版标识，包装为 workflow_input。首轮 Blue 后保存攻击快照并返回建议 |
| AgentArts 主流程 | workflow_input → workflow_output | 逐角色检查输入、输出和工具证据。保存原计划、版本、基准摘要、模拟口径及各轮快照。完整流程已执行复测时直接复用核准结果 |
| POST /api/v1/chaos/retest | retest_request → retest_response | 校验访问权、场景、original_rule_version、random_seed 和 patches 内 target_rule_id、after_text。恢复原始输入与已核准 Diff，内部保留原版 rule_version，补丁版单列 patch_version |

桥接层可参考 [validation.py](../contracts/validation.py) 的 `validate_attack_response()` 与 `validate_retest_response()`。将服务端留存的 `expected_input` 作为独立参照，复测另带首轮 `attack`。不能仅凭相同场景名续接。当前本地校验只接受两种本地来源和对应的本地引用，未来云端来源及其证据须单独定义并核验。

`project(report, action)` 返回服务端内部快照，`frontend(report, action)` 返回浏览器字段，`http_response(report, action)` 给出建议状态码和正文。缺少种子等 `INVALID_INPUT` 以 HTTP 422 和 `invalid_input_response` 返回，仅包含 `detail.code` 与 `detail.message`。其余已取得的业务终态按 HTTP 200 建议投影，前端再看业务状态。清原生 FastAPI 的请求体结构错误可能另有数组格式，仍待三方统一。

### InvokeRuntime 接线

保留 [InvokeRuntime 参数表](https://support.huaweicloud.com/api-agentarts/InvokeRuntime.html)和[流式响应事件](https://support.huaweicloud.com/api-agentarts/agentarts_07_0056.html)作为核验清单。以下均需按目标实例确认。

1. 从部署详情核对 `POST /runtimes/{runtime_name}/invocations`。根据选定的 IAM、OAuth 2.0 或 API Key 核验 Authorization 及签名要求。IAM 另核对 `X-Sdk-Content-Sha256` 的 `UNSIGNED-PAYLOAD` 约定。凭证、签名和会话信息只由清的服务端管理，不写入仓库、提示词、浏览器或可见日志。
2. 检查 JSON 请求头、`x-hw-agentarts-session-id` 的字符与长度限制（历史要求为英数字、下划线、连字符，至多 64 字符）、会话隔离、`X-Request-Id` 关联以及 `X-Invoke-Mode` 的 published 与 debug 范围。会话标识不能替代平台 Trace。
3. 工作流 `inputs` 对应开始节点所需变量。独立画布 v1.0.0 使用 String 型 query，运行时映射尚待验证。蓝图的备用字符串入口在 `inputs.payload` 放入一次序列化的 workflow_input。原预检仅使用 `inputs.query` 承载原文。单智能体直调的参数表另核。
4. 服务端按 SSE 帧解析 data。核对 `workflow_finished` 的 `data.status.desc`，区分 waiting 与 succeeded。不能仅按数字码、增量 message、HTTP 200 或 end 判成功。仅在唯一成功终态且无错误时按部署映射解析 `data.outputs.user_fields` 的 `result` 或 `responseContent`，再通过契约与语义校验。断流、冲突终态、异常或超时立即停止。
5. 若顺需要轮询，清再实现限定有效期的任务查询。浏览器只接收脱敏状态和业务结果，不接收原始 SSE、推理文本或内部日志。

### 四工具与正常样本

[mcp_binding.json](../workflow/mcp_binding.json) 固定引擎版本 0.1.0。[adapter.py](../workflow/adapter.py) 默认经 [engine.py](../workflow/engine.py) 直接调用 `breakpoint_mcp.promo` 和 `breakpoint_mcp.risk`。已预留 Python 3.11+ 安装 MCP SDK 后的 `breakpoint-mcp` stdio 配置与 HTTP 配置，两者在默认运行器中均关闭。FastMCP 每个工具接受一个 `payload`。场景、补丁版本、计划摘要和重试计数留在编排层。

| 工具 | 请求样例与响应样例 | 联调核对 |
| --- | --- | --- |
| simulate_promo_exploit | simulate_promo_exploit_input → simulate_promo_exploit_output | `items` 用 sku、unit_price、quantity、cost。按 threshold_off → member_rate → coupon 排序，指定 partial_refund、refund_sku 与重算策略。核对 valid、实付、退款、净额、利润、亏损、套利收益、轨迹和假设 |
| estimate_financial_exposure | estimate_financial_exposure_input → estimate_financial_exposure_output | 以套利收益为本例单笔模拟基数，核对种子、预算、窗口、次数、难度和单量。关闭预算时省略 budget_cap_cents。核对 P50、P95、最大值、hourly_series、simulation_parameters、estimate_type 与 assumptions |
| verify_rule_patch | verify_rule_patch_input → verify_rule_patch_output | 同订单的 attack_before、attack_after，正式 normal_user_scenarios 只传 before/after，ux_threshold 取 0.80。核对 patch_effective、retest_passed、单笔 post_patch_loss_cents、剩余 SKU、保留数、总数、UX 与轨迹 |
| calculate_risk_metrics | calculate_risk_metrics_input → calculate_risk_metrics_output | BRS 采用四项分值和固定权重。复测后用相同参数重新模拟敞口，再将前后峰值成对交给工具计算 exposure_reduction_rate |

以仓库根 `examples/main_case.json`、`examples/retest_case.json` 和 `examples/normal_user_baseline.json` 为准。后者逐项核验 before、after 和 expected。前四例实付及退款保持，第五例退款从 10000 分变为 8800 分，保留率 4/5。Roxy 的[评审草案](../benchmarks/normal_user_review_draft.json)不可参与正式 UX 判定。

主例原版 v1 实付 26800 分，退款 10000 分，商家净额 16800 分，利润 −1200 分，商家亏损 1200 分，套利收益 3300 分。固定种子 20261212，以 10000 单、难度 3、24 小时、5000 次模拟和 50000000 分预算得到 P50 为 8253300 分、P95 为 8484300 分、峰值为 8764800 分。v2 重算退款后商家亏损和套利收益均为 0，模拟峰值为 0。资金敞口是基于输入参数的模拟估算，不构成真实损失预测。

### 统一业务错误

业务完成时 error 为 null。失败与复核时记录 code 和脱敏 message。以下为工作流状态。请区分运行时鉴权、工具鉴权和输入校验错误。

| 错误码 | status | 决策与展示 |
| --- | --- | --- |
| INVALID_INPUT | failed | 缺参、非法单位或版本。拒绝调用并提示修正 |
| NO_PROMO_RULE | failed | 无促销或注入，跳过所有工具 |
| INVALID_AGENT_OUTPUT | failed | 结构、引用、原文或证据不符，拒绝推断 |
| AGENT_TIMEOUT | failed | 模型超时，终止并忽略迟到结果 |
| NODE_FAILED | failed | 其他节点异常，只显示脱敏说明 |
| MCP_NOT_CONNECTED | needs_review | 未接通，保留候选和缺测状态 |
| MCP_TIMEOUT | failed | 工具超时，停止当前流程 |
| MCP_AUTH_ERROR | failed | 请清核实工具权限，隐藏服务端详情 |
| INVALID_MCP_RESPONSE | failed | 结果缺失、非法或前后矛盾，拒作证据 |
| EVIDENCE_CONFLICT | needs_review | 列出冲突计划编号，不择优裁决 |
| UNVERIFIED_RISK | needs_review | 无有效证据或仍有未验证项，禁止复测 |
| UX_REGRESSION_FAILED | needs_review | UX 低于项目阈值，立即终止 |
| MAX_RETRY_EXCEEDED | needs_review | 两轮仍未修复，禁止继续 |

## 给顺的展示约定

五套文件均含 `action`、`request`、`response`。运行 `node agentarts/scripts/check_frontend.mjs` 会用 7596713 的历史消费者回放，再检查现有 v1 对不兼容响应的拒绝。前四种非失败响应另经 `validate()` 检查。该脚本不发网络请求，不能据此认定后端已部署或页面已验收。

| 样例 | 预期显示 | 来源和判断点 |
| --- | --- | --- |
| [攻击完成](../contracts/examples/frontend/attack_completed.json) | completed，待应用首轮补丁 | LOCAL_REAL_MCP，原版 v1、退款条款 R4，攻击阶段不得显示复测结论 |
| [复测通过](../contracts/examples/frontend/retest_completed.json) | completed / passed | LOCAL_REAL_MCP，v1 → v2，4/5 保留，模拟敞口下降 100% |
| [未验证候选](../contracts/examples/frontend/attack_unverified_risk.json) | needs_review / UNVERIFIED_RISK | LOCAL_TEST_HARNESS_ONLY，注入 valid=false，展示待调查项。无已确认漏洞、无补丁、金额缺测 |
| [两轮耗尽](../contracts/examples/frontend/retest_max_retry_exceeded.json) | needs_review / MAX_RETRY_EXCEEDED，复测 failed | LOCAL_REAL_MCP，主商品成本比例改为 6400 基点，独立场景快照。v3 套利收益归零但单笔商家仍亏损 1200 分，禁止显示通过 |
| [工具超时](../contracts/examples/frontend/attack_mcp_timeout.json) | failed / MCP_TIMEOUT | LOCAL_TEST_HARNESS_ONLY，模拟首次计价超时，历史 request 走抛错路径 |

- 首两例使用 `promo-demo-001` 和 40 元直播券假设。顺的内置 Mock 为 `DEMO-001`、20 元券、退款规则 R3、9/10 保留，须与正式样例分开展示。成本变体复用主例 ID 与种子，服务端按原始输入摘要隔离。
- 原始 `attack_plans` 均标 unverified。裁决后 `candidates` 和 `vulnerabilities` 分列。已确认卡片保留计划、规则、前提、步骤和 `proof.tool/input/output`。工作流提案可通过 `unknowns` 读取按调查原因码生成的文案。请顺再确认独立候选卡的展示。
- 补丁按同一 `plan_id` 和 `target_rule_id` 展示原文、操作、Diff、理由与影响。工作流未复测为 `not_run`，攻击投影省略复测字段。复测投影将未运行映射为 `needs_review`。首轮通过计 0，第二轮通过计 1，耗尽计 2。0.79 立即复核，0.80 是 MVP 阈值。通过还须版本演进、计数与得分一致、补丁有效、复测通过且无残留路径。
- BRS 按敞口、可利用性、范围、可信度分别加权 35%、25%、20%、20%。主例[演示分项](../benchmarks/demo_brs.json)为 80、60、50、90，工具加权得 71。补丁后缺分项时保留 N/A。浏览器接收 null 表示缺测，数字 0 表示实际计算为零。无基线时不计算下降比例。收敛率允许为负，超出 `Number.MAX_SAFE_INTEGER` 的绝对基点值按十进制字符串交付，显示比例仍取 `exposure_reduction_rate`。
- 页面与导出应保留版本、来源、错误、业务参数、模拟参数、种子、`trace_ref` 和免责声明。替身始终标明离线故障注入。本地引用不可充作云端 Trace。内层 `request_snapshot`、各轮快照与完整 Trace 不发送给浏览器。
