# AgentArts 五角色工作流搭建手册 · 2.0

[v1.5.2 审查](../../docs/review_v1.5.2.md) · 本手册保留离线蓝图。已发布画布的 Parser 独立分类、证据冲突终止及回导方法见[画布同步说明](../cloud/README.md)。

按[编排规格](workflow_spec.json)在西南-贵阳一的独立任务型测试草稿中手工配置，保留[原预检](../precheck/README.md)。规格的 `LOCAL_BLUEPRINT_ONLY` 标记表示仅供搭建和核对，请勿作为平台 DSL 导入。字段以[项目契约](../contracts/breakpoint.schema.json)为准，行为可用[本地执行器](offline_runner.py)复核。

| 验证范围 | 证据边界 |
| --- | --- |
| 已本地真实 MCP 引擎验证 | 默认 `LOCAL_REAL_MCP`。五个角色采用[本地策略](../agents/policy.py)，四项计算调用清的仓库源码。 |
| 已本地离线替身验证 | `LOCAL_TEST_HARNESS_ONLY`。显式注入角色、工具故障或使用 `--disconnected`，用于演练异常和重试。 |
| 待华为云控制台实测 | 五个模型节点、工作流内知识检索、嵌套对象传输、循环短路、远程工具可达性与鉴权、Trace 及发布。历史预检和[三库独立查询](../docs/kb_console_check.md)只覆盖各自记录的范围。 |

## 一、搭建顺序

点号表示在参数面板通过「引用」选择的上游路径。下图用 SIM、EST、RISK、VERIFY 简写四个工具，实际节点名和参数见第四、五节。将 Plans 设为串行数组循环，将 Blue 至 Decision 设为最多两轮的循环。每次收到终止信号都要退出所在循环，跳过后续业务节点。

~~~text
Start → KBB → Parser → KBA → Red → Plans
  │             │                  ├─ 逐项 READY → SIM ── 未复现 → Plans 下一项
  │             │                  │                 └─ 满足证据条件 → EST → 存证 → Plans 下一项
  │             │                  ├─ 非空且每项都有证据 → RISK → Judge
  │             │                  └─ 空列表或证据不全 ────────→ Judge
  └─ 输入拒绝 ──┴─ 无条款 → Report
Judge ── 冲突 → Report
  └─ KBC → Blue ── 证据不足 → Report
            └─ VERIFY → SimAfter → EstimateAfter → RiskAfter → Retest → Decision
             ↑                                                          │
             └──────── 仅首轮有残留且 UX 达标，保存前轮状态再回 Blue ─────┘
Decision 的终止分支及任一业务节点的异常出口 → Report → End
~~~

在开始节点设置三个必填值。`inputs.scenario_id`、`inputs.rule_version` 为 String，`inputs.request` 为 Object。对象传输受限时可改为单个必填 String `inputs.payload`，在确定性步骤严格解析出整个 `workflow_input`。两种入口择一，旧预检的 `inputs.query` 不参与绑定。

## 二、初始化与 Start 赋值

每次新运行深拷贝规格的 `state`，列表互相独立。下表统一省略 `state.`。`context`、`terminal` 是编排器维护的对象。报告时统一从这两个对象取对应值，不允许请求或模型直接写入。

| 变量 | 初始值 |
| --- | --- |
| `scenario_id`、`rule_version` | `local-invalid`、`v1`，仅供无效输入的内部记录使用 |
| `context.source`、`context.trace_ref`、`context.trace` | `LOCAL_REAL_MCP`、`local:local-invalid`、`[]` |
| `terminal.status`、`terminal.error`、`terminal.retest_status`、`terminal.retest_summary` | `failed`、`null`、`not_run`、`未执行复测` |
| `retry_count`、`round`、`search_text` | `0`、`0`、空字符串 |
| `plan`、`attack_before`、`attack_after` | 均为 `null` |
| `previous_patches`、`remaining_attack_paths`、`normal_user_scenarios`、`mcp_proofs` | 各为 `[]` |
| `parsed_rules`、`missing_fields`、`assumptions`、`attack_plans`、`simulations` | 各为 `[]` |
| `candidates`、`vulnerabilities`、`conflicts`、`blue_patches`、`investigation_suggestions`、`remaining_vulnerabilities`、`rounds` | 各为 `[]` |
| `brs_components` | 对象的 `exposure`、`exploitability`、`scope`、`confidence` 均为 `"N/A"` |
| `random_seed`、`business_params`、`request_snapshot`、`baseline_digest`、`baseline_exposure`、`simulation_params` | 各为 `"N/A"` |
| `brs_basis`、`risk_before`、`brs_score_before`、`brs_score_after`、`patch_version`、`verification` | 各为 `"N/A"` |
| `max_loss_before_cents`、`hourly_loss_curve_before`、`max_loss_after_cents`、`hourly_loss_curve_after`、`exposure_reduction_rate`、`exposure_reduction_bps`、`ux_preservation_score` | 各为 `"N/A"` |
| `disclaimer` | 基于输入参数的模拟估算，不构成真实损失预测。 |

**Start** 对 `workflow_input` 进行结构与语义校验，检查标识符、原文、业务参数、种子、原版及后续两个补丁版本。金额使用整数分，折扣和成本率用整数基点。按下表装入可信配置。

| 目标 | 来源或计算 |
| --- | --- |
| `scenario_id`、`rule_version` | `Start.scenario_id`、`Start.rule_version`。主案例读取[正式输入](../../examples/main_case.json)的 `promo-demo-001`、`v1`，配合[业务请求](../benchmarks/main_case.json) |
| `random_seed`、`business_params` | `Start.request.random_seed`、`Start.request.business_params`。缺少合法值时保留 `"N/A"` 并拒绝输入 |
| `context.source`、`context.trace_ref` | 受信执行器判定来源。按 `TRACE_PREFIX[state.context.source] + Start.scenario_id` 赋值，真实引擎使用 `local:`，受控替身使用 `test:`。远端来源由 v1.5.2 服务端桥接与回执链独立核对 |
| `normal_user_scenarios`、`baseline_digest` | `rows = config.baseline.scenarios`。先调用 `check_normal(rows)`，通过后分别赋 `pairs(rows)` 和 `digest(rows)` |
| `brs_basis`、`brs_components` | 服务端显式传入分项时用 `provided` 和 `components(parts)`。未传且请求等于主案例时用 `demo` 和[演示分项](../benchmarks/demo_brs.json)。其余用 `"N/A"` 和 `components({})`。评分输入先供工具和 Judge 使用，裁决成功后才发布 |
| `search_text` | `Start.request.raw_rule_text + " "`。Parser 成功后再追加缺项名 |

[引擎加载器](engine.py)直接读取[核准正常用户基准](../../examples/normal_user_baseline.json)，检查编号唯一，按每行 `before`、`after` 分别计算实付、退款并核对 `expected` 的四项金额和 `preserved`。传入的完整行必须与正式基准一致。`check_normal` 只校验，不返回行，`pairs` 仅保留每行的 `before`、`after`。完整行供摘要与复核使用。[评审草案](../benchmarks/normal_user_review_draft.json)不参加 UX 计算。

Start 无效走 `INVALID_INPUT`。敏感原文或注入指令在首次检索前阻断，记录 Parser 拒绝事件，按 `NO_PROMO_RULE` 结束。不得把被拒原文复制到 `request_snapshot`。

## 三、检索、模型与角色赋值

将每个知识检索节点限制在表中单库，`query` 引用当时的 `state.search_text`。取 `output_list` 后将完整卡片转换为仅含 `id`、`kb_type`、`content` 的对象，按[审核库](../knowledge/README.md)和[检索守卫](../knowledge/search.py)执行 `normalize_cards(库别, output_list)`。上限 20 条，逐条核对编号、正文、来源、版本、审核状态、用途和免责声明，再按首次命中顺序去重。角色输入必须等于规范化结果。无匹配返回 `[]`，错库、篡改、无法校验或检索异常走 `NODE_FAILED`。

| 节点 | 绑定库及版本 | 查询时机与消费者 |
| --- | --- | --- |
| KBB | BreakPoint-B-规则术语 v1.1 | Start 后检索一次，Parser、Judge 共用，术语卡不能添加条款 |
| KBA | BreakPoint-A-攻击假设 v1.0 | Parser 追加缺项名后，供 Red 提出假设 |
| KBC | BreakPoint-C-补丁模板 v1.0 | Judge 无冲突后，使用更新后的查询，供 Blue 两轮共用 |

云端试搭前先更新 B 至 v1.1，核对分段是否含完整来源。历史查询 A03 和 C03 都排第四，C03 显示零分。可从 Top K=5 开始试验，按主题复核过滤效果，零分片段不可作为依据。检索结果不能替代工具证据。

**角色配置** 逐行复制下表的系统提示词。输入、输出两个展平文件各自可独立粘贴，均由[生成脚本](../scripts/flatten_schemas.py)从契约展开。模型用户提示词只引用 `role_input = JSON.stringify(bindings)`。仅取最终 `raw_output`，执行[严格 JSON 解析及契约校验](../contracts/validation.py)和[独立角色检查](../agents/guards.py)，流程为 `loads → validate → check_role`。拒绝重复键、额外字段、Markdown 包装、擅改编号及伪造证据。平台能否完整支持各关键字和输入长度仍需实测。

所有角色的 `scenario_id`、`rule_version` 分别引用 `Start.scenario_id`、`Start.rule_version`，第二轮仍用原版。表内单独出现的节点名表示该节点整份校验后输出。角色输出契约名为小写角色名加 `_output`，输入同理用 `_input`。

| 系统词与独立 Schema | 其余输入绑定 |
| --- | --- |
| [Parser](../agents/parser/system.txt) · [输入](../agents/parser/input.flat.json) · [输出](../agents/parser/output.flat.json) | `request ← Start.request`，`knowledge ← KBB` |
| [Red](../agents/red/system.txt) · [输入](../agents/red/input.flat.json) · [输出](../agents/red/output.flat.json) | `request ← Start.request`，`parser ← Parser`，`knowledge ← KBA` |
| [Judge](../agents/judge/system.txt) · [输入](../agents/judge/input.flat.json) · [输出](../agents/judge/output.flat.json) | `request ← Start.request`，`parser ← Parser`，`attack_plans ← Red.attack_plans`，`mcp_proofs ← state.mcp_proofs`，`knowledge ← KBB`，`brs_components ← state.brs_components`，`source ← state.context.source` |
| [Blue](../agents/blue/system.txt) · [输入](../agents/blue/input.flat.json) · [输出](../agents/blue/output.flat.json) | `parser ← Parser`，`vulnerabilities ← Judge.vulnerabilities`，`candidates ← Judge.candidates`，`knowledge ← KBC`。`retry_count`、`previous_patches`、`remaining_attack_paths` 取 `state` 同名字段 |
| [Retest](../agents/retest/system.txt) · [输入](../agents/retest/input.flat.json) · [输出](../agents/retest/output.flat.json) | `verification ← verify_rule_patch`，`max_loss_after_cents ← EstimateAfter.max_loss_cents`。`retry_count`、`patch_version`、`max_loss_before_cents`、`attack_after` 取 `state` 同名字段 |

1. **Parser** 校对原文逐字摘录、顺序和连续编号。`reason=NO_PROMO_RULE` 直达 Report。`OK` 时复制 `parsed_rules`、`missing_fields`、`assumptions` 至 `state` 同名字段，赋 `state.request_snapshot = Start.request`，再将 `join(Parser.missing_fields, " ")` 追加至 `state.search_text`。
2. **Red** 校验计划编号、规则归属、业务参数与假设。赋 `state.attack_plans = Red.attack_plans`，在任何工具调用前执行 `state.candidates = deepcopy(state.attack_plans)`。原始计划始终保留 `unverified`。主案例为 `refund`，目标 `R4`，未约定重算时保留缺项并明示按不扣回优惠做演示。
3. **Judge** 在计划循环后复核请求、响应、摘要与规则。通过后将 `candidates`、`vulnerabilities`、`conflicts`、`brs_components`、`brs_score_before` 分别写入 `state` 同名字段。候选与确认项互斥，二者完整覆盖原计划。发生冲突时保留冲突归属，走 `EVIDENCE_CONFLICT`，不执行 Blue。
4. **Blue 和 Retest** 按第五节逐轮赋值。任何模型超时走 `AGENT_TIMEOUT`，模型输出或语义校验失败走 `INVALID_AGENT_OUTPUT`。

## 四、四工具绑定与 Plans 循环

[绑定清单](mcp_binding.json)锁定版本 `0.1.0`。默认 Python 3.9+ 由[适配器](adapter.py)调用 `local_transport(name, request)`，加载仓库的 `breakpoint_mcp.promo`、`breakpoint_mcp.risk`，无需 MCP SDK。预留的 stdio 和 HTTP 均关闭。Python 3.11+ 且安装 MCP 依赖时，`breakpoint-mcp` 服务 `breakpoint-chaos-mcp` 的工具参数为单个 `{"payload": request}`。HTTP 地址与鉴权引用留空，接入前由服务端核准。

本地单次调用默认超时 5 秒，节点自动重试 0 次，云端需另行核准时限。输入、输出分别用真实工具名加 `_input`、`_output` 校验。进程内正常返回后由适配器记录完成状态。带信封的返回须核对 `tool`、`tool_version`、`execution_status=completed` 和 `result`。失败、异常轨迹、敏感内容、版本或数值矛盾立即停止，禁止模型代算。

**Plans** 的数组输入引用 `Red.attack_plans`，最多 32 项。每次将当前项赋给 `state.plan`，下文简写为 `plan`。只有 `missing_evidence_code == READY` 可发起 SIM。单用户历史、预算实际占用、未知执行顺序、零价或不支持的动作等缺证项留为候选，模拟请求为 `null`。空列表直接进入 Judge。

| 节点 | 参数引用和成功赋值 |
| --- | --- |
| SIM · `simulate_promo_exploit` | 从 `plan.simulate_promo_exploit` 取 `currency`、`items`、`promotion_rules`、`exploit_action`、`refund_sku`、`refund_policy`。向 `state.simulations` 追加 `{plan_id: plan.plan_id, result: SIM}` |
| EST · `estimate_financial_exposure` | `loss_per_order_cents ← SIM.exploit_gain_cents`。从 `plan.estimate_financial_exposure` 取 `expected_orders`、`exploit_difficulty`、`has_budget_cap`、`budget_cap_cents`、`time_horizon_hours`、`simulation_runs`、`random_seed`。剔除 `loss_source`，无预算上限时省略 `budget_cap_cents`。存证后回 Plans |
| RISK · `calculate_risk_metrics` | 仅当列表非空且每个计划均有完整证据时调用。将 `state.brs_components` 中的 `exposure`、`exploitability`、`scope`、`confidence` 依次绑定 `financial_exposure_score`、`exploitability_score`、`impact_scope_score`、`evidence_confidence_score`。缺项省略，分数保留 `"N/A"`。成功后进入 Judge |
| VERIFY · `verify_rule_patch` | 仅由修补循环调用，四个实际参数见第五节 |

SIM 仅处理 CNY 合成订单。商品含 `sku`、`unit_price`、`quantity`、`cost`，优惠取原文涉及项并按 `threshold_off → member_rate → coupon` 排序。`exploit_action` 固定为 `partial_refund`，退款开关为 `refund_policy.recalculate_or_claw_back_benefit`。核对实付与退款不超过原价，非退货退款必须为零，商家净额等于实付减退款，亏损等于负利润的绝对值或零，套利收益不超过退款。保留引擎计算轨迹和假设。

**进入 EST 的条件** 为 `SIM.valid AND plan.strategy == partial_refund AND SIM.merchant_loss_cents > 0 AND SIM.exploit_gain_cents > 0`。否则直接继续下一项。主案例每单敞口输入取套利收益 3300 分，单笔商家亏损另计 1200 分。对照计价成功本身不能确认漏洞。

EST 校验 `simulation_parameters` 回显、种子、分位数与峰值、`hourly_series` 的时点和单调性、末值及预算。无上限时预算回显为 `null`。每条证据向 `state.mcp_proofs` 追加一次，包含 `plan_id`、`rule_id`、`source`、`tool=simulate_promo_exploit`、`tool_version`、`execution_status` 和四份原始对象 `request`、`result`、`exposure_request`、`exposure`，分别保存对应的 `request_digest`、`result_digest`、`exposure_request_digest`、`exposure_digest`。任何一项未通过校验都不存证。

循环结束时证据不全跳过 RISK，仍进入 Judge。BRS 分项的权重依次为 35%、25%、20%、20%，演示输入 80、60、50、90 得 71。Judge 必须与 RISK 返回值一致。`state.risk_before` 取核对后的工具结果，未调用或存在冲突则为 `"N/A"`。

无冲突且有确认项时，将其中 `exposure.max_loss_cents` 最大的证据赋给 `state.baseline_exposure`，同值选首条，不叠加可能重合的路径。按下表解包。无证据时基线和对应指标均为 `"N/A"`，不构建复测请求。

| 目标 | 取自 `state.baseline_exposure` |
| --- | --- |
| `state.attack_before` | `request` |
| `state.simulation_params` | `exposure_request`，保留补丁前的请求口径 |
| `state.max_loss_before_cents` | `exposure.max_loss_cents` |
| `state.hourly_loss_curve_before` | `curve(exposure)`，逐小时取 `hour` 和 `max_loss_cents`，后者写入 `loss_cents` |

## 五、Blue 至 Decision 的修补循环

首轮 `retry_count=0`，第二轮为 `1`。先保存前轮补丁与残留。每次进入 `Blue.on_enter` 按 `state.round = state.retry_count + 1` 标记调用。清空 `remaining_vulnerabilities` 为 `[]`，将 `verification`、`ux_preservation_score`、`max_loss_after_cents`、`hourly_loss_curve_after`、`exposure_reduction_rate`、`exposure_reduction_bps`、`brs_score_after` 重置为 `"N/A"`。已存 `rounds` 不清空。

**Blue** 将 `blue_patches`、`investigation_suggestions` 写回同名状态。每条补丁绑定已确认的 `plan_id` 和 `target_rule_id`，`before_text` 必须逐字匹配。首轮 `operation=recalculate_refund`，仅对上轮残留可用 `recheck_single_refund`。后者只复核单次退款。合并退款条款后仍存在冲突或不确定性时用 `retain_refund` 保留原政策，转人工复核。分批账本由扩展策略 `returns` 独立验证。调查建议仅含 `plan_id`、`rule_id`、`missing_evidence_code`，未复现的 `READY` 改为 `NOT_REPRODUCED`，由 `render_suggestion` 展示。没有候选时建议为 `[]`。

若无确认项、仍有候选或原计划数不等于 1，走 `UNVERIFIED_RISK`，保留调查建议，`retest_status=not_run`。否则执行 `Blue.on_ready` 进入本轮复测。`retry_updates` 不提前递增补丁版本。

1. 赋 `state.patch_version = next_version(Start.rule_version, state.round)`。例如原版 `v1`，两轮依次 `v2`、`v3`。`state.attack_after = patched_order(原计划, Blue.blue_patches)`，仅开启退货重算。`terminal.retest_status` 先置 `failed`，`terminal.retest_summary` 置「本轮复测未通过」。
2. 向 `state.rounds` 追加快照，写入 `patch_version`、`blue=Blue` 和必填布尔 `patch_applied=true`。`verification`、`simulation`、`exposure`、`metrics`、`verdict` 初始均为 `"N/A"`，每个步骤通过校验后依次填写。只有本地显式注入 `PatchActivationFault` 才允许 `patch_applied=false`，用原订单重算，单笔亏损仍须与引擎一致。
3. **VERIFY** 只传 `attack_before ← state.attack_before`、`attack_after ← state.attack_after`、`normal_user_scenarios ← state.normal_user_scenarios`、`ux_threshold ← limits.min_ux`，阈值为 `0.80`。另存调用上下文 `random_seed ← Start.request.random_seed`、`baseline ← state.simulation_params`、`patch_version ← state.patch_version`、`original_plans ← Red.attack_plans`、`patches ← Blue.blue_patches`。这些上下文字段不得加入工具请求。
4. 检查样本总数非零且匹配，保留数在合法范围内，UX 精确等于保留数除以总数。`remaining_attack_paths` 为原退款 SKU 列表，有单笔亏损时应为 `[attack_after.refund_sku]`，否则为 `[]`。核对补丁效果、预算和计算轨迹，将结果写入本轮 `verification`。

| 后续节点 | 输入和本轮快照赋值 |
| --- | --- |
| SimAfter | 再调 SIM，六个参数均取 `state.attack_after` 同名字段。须 `valid=true` 且 `merchant_loss_cents == verification.post_patch_loss_cents`。结果写入 `simulation` |
| EstimateAfter | 再调 EST，复制 `state.simulation_params`，仅将 `loss_per_order_cents` 替换为 `SimAfter.exploit_gain_cents`。复用种子、订单规模、模拟次数、时长、难度与预算，继续执行限额检查。结果写入 `exposure` |
| RiskAfter | 再调 RISK，只传 `loss_before_cents ← state.max_loss_before_cents`、`loss_after_cents ← EstimateAfter.max_loss_cents`。结果写入 `metrics`。没有补丁后分项，`brs_score` 保留 `"N/A"` |
| Retest | 按第三节绑定。独立复核 `decision`、`reason`、`exposure_reduction_bps` 后写入 `verdict` |

**Decision** 将本轮 `verification`、`verification.ux_preservation_score` 写回 `state.verification`、`state.ux_preservation_score`。残留 SKU 映射回原 `plan_id` 写入 `state.remaining_vulnerabilities`。`max_loss_after_cents`、`hourly_loss_curve_after` 分别取 `EstimateAfter.max_loss_cents`、`curve(EstimateAfter)`。`brs_score_after`、`exposure_reduction_rate` 取 RiskAfter 的 `brs_score` 和 `exposure_reduction_rate`，`exposure_reduction_bps` 取 Retest 同名字段。收敛率按前后模拟敞口计算，基点为 `(before − after) × 10000 / before`，半基点远离零，保留负值，零基线为 `"N/A"`。`post_patch_loss_cents` 是单笔商家损失，不能代替补丁后模拟敞口。

按表中顺序判断。`preserved` 和 `total` 分别取 VERIFY 的 `normal_user_scenarios_preserved` 和 `normal_user_scenarios_total`。先验证输入、响应和角色结论相互一致，禁止用显示时四舍五入的 UX 判断。

| 优先级与条件 | 赋值与出口 |
| --- | --- |
| 1. 节点出错 | 立即停止，保留首个安全错误，走 Report |
| 2. `preserved * 5 < total * 4` 或 `ux_preservation_score < 0.80` | `needs_review / UX_REGRESSION_FAILED`，禁止重试 |
| 3. 下方通过条件全部成立 | `completed`，`retest_status=passed`，`error=null`，保留计数 0 或 1，按可信来源生成摘要 |
| 4. `retry_count == 0 AND ux_preservation_score >= 0.80 AND residual_risk AND Retest.decision == retry` | `previous_patches ← Blue.blue_patches`，`remaining_attack_paths ← state.remaining_vulnerabilities`，`retry_count ← 1`。仅回 Blue，下一轮按原版加 2 生成版本 |
| 5. 第二轮仍有残留 | `retry_count ← 2`，`needs_review / MAX_RETRY_EXCEEDED`。计数 2 仅表示耗尽，不开启第三轮 |

~~~text
retry_count < 2 AND retest_passed AND patch_effective AND post_patch_loss_cents == 0
AND remaining_attack_paths is empty AND preserved * 5 >= total * 4
AND ux_preservation_score >= 0.80 AND Retest.decision == passed
~~~

## 六、错误回退、Report 与 End

任一失败出口先写 `state.terminal.error = {code, message}`，只使用安全消息。按下表设置 `state.terminal.status`，将安全摘要写入 `state.terminal.retest_summary`。成功时，真实引擎使用「本地真实引擎复测通过」，受控替身使用「离线替身分支通过」。未开始复测时 `state.terminal.retest_status=not_run`，已开始但未通过时为 `failed`。遇到异常立即跳过余下业务节点，禁止用部分结果判通过。

| 状态与错误码 | 回退或保留内容 |
| --- | --- |
| `failed / INVALID_INPUT` | 无效入口、样本或工具请求停止处理。缺失值不补造。对外返回 HTTP 422，正文符合 `invalid_input_response`，形如 `{"detail":{"code":"INVALID_INPUT","message":"工作流输入、评分分项或样本无效"}}` |
| `failed / NO_PROMO_RULE` | 保留空解析与空计划，不再检索或计算 |
| `failed / INVALID_AGENT_OUTPUT`、`AGENT_TIMEOUT` | 丢弃本次模型输出，保留上一个通过校验的状态 |
| `failed / MCP_TIMEOUT`、`MCP_AUTH_ERROR`、`INVALID_MCP_RESPONSE` | 停止调用，拒绝写入本次失效的金额、轨迹和结论 |
| `failed / NODE_FAILED` | 检索、隔离或其他节点异常，保留已有安全快照 |
| `needs_review / MCP_NOT_CONNECTED` | 保留候选和已完成步骤，未测值保持 `"N/A"` |
| `needs_review / EVIDENCE_CONFLICT` | 保留候选与冲突编号，不发布综合分或执行修补 |
| `needs_review / UNVERIFIED_RISK` | 保留裁决结果和已校验建议，跳过 VERIFY |
| `needs_review / UX_REGRESSION_FAILED`、`MAX_RETRY_EXCEEDED` | 保留本轮校验结果、残留路径及逐轮快照，结束复测 |

**Judge 尚未完成时的统一回退** 包括 SIM、EST、RISK 在内的任一前置步骤失败时，`state.candidates ← deepcopy(state.attack_plans)`，`state.vulnerabilities ← []`，`state.blue_patches ← []`。`brs_components` 四项恢复 `"N/A"`，`risk_before`、`brs_score_before`、`baseline_exposure`、`simulation_params`、补丁前敞口及曲线保持 `"N/A"`。已保存的 `simulations` 可供排错，不得越过 Judge 升级候选。若 Red 也未完成，则 `attack_plans` 与 `candidates` 均为空。

**Report** 按规格 `nodes.Report.bindings` 逐字段组装 `workflow_output`。`source`、`trace_ref`、`trace` 读取 `state.context` 同名字段。`status`、`error`、`retest_status`、`retest_summary` 读取 `state.terminal` 同名字段。其余字段均读 `state` 同名字段，特别是 `Report.candidates ← state.candidates` 与 `Report.vulnerabilities ← state.vulnerabilities`。不直接引用可能未执行的 Judge 或 Retest。`plan`、`mcp_proofs` 等仅内部使用的中间变量不额外输出。

每次调用及终止事件向 `state.context.trace` 追加 `sequence`、`node`、`round`、`scenario_id`、`rule_version`、`status`、`input_digest`、`output_digest`。序号从 1 开始，修补前轮次为 0。Plans 仅作循环控制，工具别名按真实工具名记录，通过轮次区分。Trace 不存原文、凭证或模型推理。Report 的输入摘要排除 Trace 自身。追加 Report 和 End 事件后，用[指标校验器](metrics_validator.py)的 `validate_report` 核对原输入、基准、历轮摘要、版本、残留和决策。报告校验失败直接中止，不回调 Report。通过后 End 的 `result` 引用完整报告，若只能传 String 则序列化一次、接收端解析一次。

## 七、平台受限时的两段式方案

若画布不能承载严格校验、循环短路或安全工具调用，由清的服务端保存受信快照、执行工具并限制轮数。[本地投影](api.py)只构造和校验响应。清现有同步计算路由是 `/v1/attacks`、`/v1/retests`。下表为顺的路由所需桥接方案，实际部署和字段对齐见[三方同步清单](../docs/sync_requests.md)。

| 拟接入口 | 服务端处理与契约 |
| --- | --- |
| `POST /api/v1/chaos/attack` | 校验 `attack_request`，包装为 `workflow_input`。运行至首轮 Blue，保存原版、计划、种子、参数、证据、正式基准摘要与补丁。用 `validate_attack_response` 检查 `attack_response`。攻击阶段完成仅表示风险评估完成 |
| `POST /api/v1/chaos/retest` | 校验 `retest_request`，按场景恢复首轮快照，核对原版、种子、目标及修改后的条款。自 VERIFY 恢复，执行 SimAfter、EstimateAfter、RiskAfter、Retest 和 Decision，最多再修补一次。用 `validate_retest_response` 连同攻击快照校验 `retest_response` |

服务端限制重放和并发，保留轮数与版本，避免从前端接收可改写的证据。禁止流程回调触发自身的入口。确实不可达时按断连分支处理。

## 八、复核与试搭

从仓库根目录运行。第二条直接校验并执行[原生复测样例](../../examples/retest_case.json)，仅覆盖 VERIFY。第三条故意断连，预期退出码 1。[独立契约样例](../contracts/examples/positive.json)的 `workflow_input` 可供主流程输入，其中 `workflow_output` 对应断连分支，角色样例分别供单节点检查。

~~~sh
PYTHONPATH=src python3 -B agentarts/workflow/offline_runner.py
PYTHONPATH=src python3 -B agentarts/workflow/offline_runner.py --retest-case examples/retest_case.json
PYTHONPATH=src python3 -B agentarts/workflow/offline_runner.py --disconnected
PYTHONPATH=src python3 -B -m unittest -v agentarts.tests.test_blueprint agentarts.tests.test_prompts
~~~

[蓝图测试](../tests/test_blueprint.py)按节点独立核对 M1 的候选与确认项映射、Judge 前回退、种子上下文、VERIFY 实参和通过条件。[提示词测试](../tests/test_prompts.py)核对各角色指令。云端试搭应分别观察无效输入、跨库召回、未复现、断连、首轮通过、二轮通过、低 UX 和两轮耗尽，核对每条出口、上下文来源及 Trace，并单独留存脱敏证据。
