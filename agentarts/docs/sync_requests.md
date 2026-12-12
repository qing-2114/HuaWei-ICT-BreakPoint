# 三方联调决策清单

仓库基线为 `f644451`。清交付了[同步计算 API](../../src/breakpoint_api/main.py)和 [MCP Server](../../src/breakpoint_mcp/server.py)，顺的[请求与校验代码](../../frontend/src/api.js)面向攻防工作流。Roxy 已把[本地报告投影](../workflow/api.py)接到双方的样例与字段约定。还需三方确定公开路由、快照持久化和展示规则，当前后端尚未托管这层投影。

## 先确定两次调用的边界

建议保留清的 `/v1` 计算接口，由清在后端另接顺当前调用的 `/api/v1/chaos` 工作流入口。两套请求体不同，单做 URL 重写无法完成转换。

| 项目 | 清当前接口 | 顺当前期望 | Roxy 本地处理与待确认项 |
| --- | --- | --- | --- |
| 攻击 | `POST /v1/attacks` 接收 `scenario_id`、`rule_version`、`calculation` 和可选 `exposure`。返回 `result` 及 `evidence_status` | `POST /api/v1/chaos/attack` 传 `scenario_type`、`raw_rule_text`、`business_params`、`random_seed`，期待顶层规则、证据、补丁和指标 | 清分配场景与原版，封装为 `workflow_input`。攻击投影止于首轮 Blue，隐藏未来复测结论。确认首轮补丁快照保存位置与期限 |
| 复测 | `POST /v1/retests` 传 `scenario_id`、`original_rule_version`、`patched_rule_version`、`verification`，返回 `result` | `POST /api/v1/chaos/retest` 提交场景、原版、种子及 `patches[].target_rule_id/after_text`。新版本读 `rule_version` | 内部 `rule_version` 始终为原版，`patch_version` 对应清的 `patched_rule_version`。对外返回 `original_rule_version` 及新 `rule_version`。清需校验授权、版本演进、种子、已核准 Diff 及场景快照 |
| 进度和超时 | 现有同步接口另有 `GET /health`。暂无任务查询 | 可直接消费终态。收到 `queued/pending/running` 后调用 `GET /api/v1/chaos/tasks/{task_id}`，整体默认超时 30 秒 | 建议首版返回同步终态。云端耗时若超出前端等待预算，由清、顺确定任务有效期、轮询和取消策略。本地单节点 5 秒、自动重试 0 次 |
| 非法输入 | 计算参数错误为 HTTP 422 与 `detail.code/message`。FastAPI 请求体结构错误还可能返回 `detail` 数组 | 当前读取 `error.message` 或顶层 `message`，对 `detail` 可能仅显示通用错误 | `http_response()` 对 `INVALID_INPUT` 返回 422 与 `{"detail":{"code":"INVALID_INPUT","message":"..."}}`，缺少种子时不编造。建议清统一两类 422，顺补读 `detail.message` |
| 运行失败 | 计算完成与复测通过由不同字段表示 | `failed` 在 `request()` 直接抛错，`needs_review` 进入 `validate()` | 工作流业务错误保留 `status` 和 `error.code/message`。本地建议成功取得业务终态时返回 HTTP 200。真实服务不可达、断流和权限失败的 HTTP 语义待清、顺确认 |

清应按访问主体、场景、原始版本和输入摘要恢复同一快照。保留业务参数、原计划、工具请求与响应摘要、正常基准摘要、首轮补丁和重试计数。相同操作重放要复用既有结果，并发更新要避免重置或重复扣减轮次。若完整流程已经执行复测，读取已核验记录即可。重试只允许首轮残留且 UX 达标时返回 Blue 一次。计数 0、1、2 分别表示尚未重试、已进入第二轮、两轮耗尽。持久化、权限隔离及并发续接待与清联调。

## 逐字段对齐

| 字段 | 清的计算口径 | Roxy 与顺的映射及待办 |
| --- | --- | --- |
| 价格、折扣与退款 | `unit_price`、`cost`、`threshold`、`discount`、`amount` 均为整数分，`rate_bps` 为支付比例。满减 → 会员折扣 → 券，按整数半入舍入，只支持 `partial_refund` | 保留工具原字段。输出金额使用 `_cents`，净额和利润可负。真实工具不接收未声明的策略、种子或版本字段 |
| 风险与证据 | 攻击 API 以 `exploit_gain_cents > 0` 标记 verified | 主流程另要求有效部分退货、正商家损失及完整 SIM、EST 证据。三方需确认“有套利收益但商家未亏损”的展示分类。保留原始 `attack_plans`，候选 `candidates` 与已确认 `vulnerabilities` 按计划互斥 |
| 风险卡和调查建议 | 工具无标题、评级、缺项文案或补丁 | `evidence.request/result` 映射到 `proof.input/output`，前提合并为 `precondition`。当前投影将已证实的亏损路径显示为 high，候选为 medium，待顺确认。顺的界面只遍历 `vulnerabilities`，建议另渲染 `candidates`。目前 `missing_fields` 和结构化调查建议经模板渲染后进入 `unknowns` |
| 模拟敞口 | [主案例](../../examples/main_case.json)取套利收益 3300 分作 `loss_per_order_cents`，单笔商家亏损另为 1200 分。输出 `hourly_series`、`simulation_parameters`、`estimate_type`、`assumptions` | 补丁前后以同一预算、种子、单量、难度、时长和次数分别模拟。各小时累计最大值投影为 `hourly_loss_curve_before/after` 整数数组。清、顺需确认展示标题、主指标口径及 P50/P95 的显示位置 |
| 预算 | `has_budget_cap=false` 时请求省略 `budget_cap_cents`，回显值为 null。启用时 0 表示零额度 | 顺的表单固定提交预算金额。当前工作流按原文“预算无上限”等明确措辞关闭模拟上限。建议三方增加独立布尔开关，区分未知、无上限、零额度和实时已耗尽 |
| 复测与 UX | `post_patch_loss_cents` 为复测单笔商家亏损。残留路径标识为 `refund_sku`。正式基准以实付、退款均保持不变判保留 | 通过原订单关联 `plan_id`，顺收到 `remaining_vulnerabilities` 风险对象数组。外层展开 `patch_effective`、`normal_user_scenarios_total/preserved`、`ux_preservation_score`。只有版本演进、证据完整、补丁有效、复测通过、零残留且 UX ≥ 0.80 才显示通过 |
| BRS | 工具接受四个 0–100 分项，按 35%、25%、20%、20% 加权 | Roxy 的 `exposure/exploitability/scope/confidence` 映射清的 `financial_exposure_score/exploitability_score/impact_scope_score/evidence_confidence_score`。顺读 `brs_components_before/after`，其中 `scope` 改名为 `impact`。主例用[演示分项](../benchmarks/demo_brs.json) 80、60、50、90 得 71。清需确认归一化和来源，补丁后暂无分项 |
| 收敛率与缺测 | `exposure_reduction_rate` 为比例，基线为零时 `N/A`，允许负值 | 内部另以整数比值计算有符号 `exposure_reduction_bps`，四舍五入到基点。浏览器将 `N/A` 接收为 null，金额 0 仍为数字。基点绝对值超过 `Number.MAX_SAFE_INTEGER` 时发十进制字符串，导出请保留原字符串或用 BigInt。顺现按前后峰值重算显示比例，建议保留服务端原值用于核对 |
| 来源与明细 | 清现有工具和 API 在本地执行，未接入云端运行时 | 本地真实引擎标 `LOCAL_REAL_MCP`，注入故障标 `LOCAL_TEST_HARNESS_ONLY`。顺需在界面和导出显示来源、`tool_calls`、`trace_ref`、版本和模拟声明。云端来源及 Trace 关联需实测后再定义 |

## 请清扩展的状态字段

以下是**提案**，当前闭集工具不接受这些字段。请清确定能否提供只读合成状态及对应计算轨迹，顺确认输入方式和未核验时的文案。

| 场景 | 建议新增状态 | 现阶段处理 |
| --- | --- | --- |
| 单用户限购、重复用券 | 单用户上限 `user_limit`、历史已用次数 `user_used_count`、已领及已核销券数、限次统计窗口和资格状态 | 缺少历史记录时保留 `USER_HISTORY` 候选，不下发伪造计算 |
| 预算占额与耗尽 | `budget_spent_cents`、`budget_reserved_cents`、额度时点、释放与回滚规则 | `BUDGET_USAGE` 保持 unverified。模拟上限只能限制累计模拟值 |
| 多次退货、累积扣回 | 历史退货明细、累计退款金额、已扣回优惠额和保留商品列表 | 当前工具仅有单次退款重算开关。第二轮条款可建议累计核对，工具仍只验证原订单的单次路径 |
| 其他计价顺序、无退货与零价输入 | 允许的顺序枚举、非退货操作类型和零价策略 | 当前只执行支持的正向顺序、部分退货与正价商品。反向顺序、无法执行的操作和零价探针保留候选 |

## 联调次序

1. 对齐[正式基准](../../examples/normal_user_baseline.json)和[复测请求](../../examples/retest_case.json)。五条正式样本按 `before/after/expected` 复算，默认保留 4 条。核准基准的版本发布与变更审批仍待三方约定。
2. 顺的 [Mock](../../frontend/src/mock.js) 使用 `DEMO-001`、20 元券、退款规则 R3 和 9/10 保留。正式演示为 `promo-demo-001`、40 元券假设、退款规则 R4 和 4/5 保留。请顺将两套输入分开标注，正式联调按[五套联调样例](publish_and_handoff.md#给顺的展示约定)回放。
3. 三方分别核对主例、成本比例变体和故障分支。成本变体复用场景 ID 与种子，仅用于独立测试，必须隔离快照。请清确认可达的部署协议、认证、工具版本、超时及错误约定，再开始云端调用验证。请勿在交接材料中粘贴凭证。
