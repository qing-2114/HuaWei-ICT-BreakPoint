# 18 项促销规则验收矩阵 · v1.3.0 候选版

2026-12-13，基线 `d924bd3`。金额均为合成订单的整数分。表内“符合”表示观察结果满足本行预期，包含预期拒绝和转人工复核。商家会计亏损、可归因套利收益、参数化模拟敞口分别记录。

- **本地引擎**使用 [计算场景](../tests/test_scenarios.py)、[桥接测试](../tests/test_chaos_api.py)和[基准](../tests/test_benchmark.py)。下表的“状态组”指 `test_stateful_attack_categories_three_modes`。
- **画布代码回放**执行 [SnapshotTests](../agentarts/tests/test_cloud.py) 中的 23 节点流程，使用模拟投票和空检索。表内方法名省略 `test_`，其中“扩展组”指 `extended_attack_categories_in_cloud_workflow`。13 个摘要只核对本地生成代码与清单。
- **在线试运行**引用[部署记录](deployment_and_acceptance.md)的原输入。v1.2.0 的主例、双违规、缺库存三组只支持第 1、4、8、12 项。下表“待补”均指待 `v1.3.0` 线上补测，旧记录仅供对照。
- **生产调用**逐项缺少已部署实例和真实调用链。平台网页、控制台试运行、本地协议测试各自单独留证。

| # | 场景与输入 | 预期及本轮实际结果 | 本地引擎 | 画布代码回放 | 在线试运行 | 生产调用 |
|---|---|---|---|---|---|---|
| 1 | 满300减50、会员88折、直播券40元、部分退货 | 叠加后亏损 1200、套利 3300，修补后均为 0，UX 4/5 | 符合 · promo-demo-001 | 符合 · main_and_residual | v1.2.0 主例 43.92s，待补 | 未验 |
| 2 | 顺序对照，R2 在 R1 前，未强制 | 按同篮两种顺序复现差价，锁定后收益 0 | 符合 · 状态组 order | 符合 · 扩展组 order | 待补 | 未验 |
| 3 | 满减、40 元券、30 元券，多券互斥 | 检出重复核销，互斥组保留首券后收益 0 | 符合 · 状态组 exclusive | 符合 · 扩展组 exclusive | 待补 | 未验 |
| 4 | 主例退回 filler，原政策未扣回 | 实付 26800，退款 10000，重算后模拟峰值 8764800 → 0 | 符合 · promo-demo-001 | 符合 · main_and_residual | v1.2.0 同第 1 项，待补 | 未验 |
| 5 | 客单价 25000，4 件凑单品按数量 [2,2] 退回 | v2 单批重算仍残留，v3 累计扣回后闭环 | 符合 · cumulative_multi_batch_returns_two_round_closure | 符合 · batch_inputs_and_errors | v1.1.0 50.64s，待补 | 未验 |
| 6 | 同篮按比例 [5000,5000]、[3333]、[6000,5000] | 合法比例按 2+2；非整件、超总量均 failed / INVALID_INPUT，含 returns_R4 与字段 | 符合 · ratio_batch_report | 符合 · batch_inputs_and_errors | 待补 | 未验 |
| 7 | 满 350 送赠品，已发未退，价值 3000 | 门槛失效后结算赠品，收益 0 | 符合 · 状态组 gift | 符合 · 扩展组 gift | 待补 | 未验 |
| 8 | 七天限购 5 件，已用 1 | 检出 user_R3，限额核销后复测通过 | 符合 · 状态组 user | 符合 · p0_01_multi_vulnerability_joint_closure_and_missing_state_control | v1.2.0 双违规 46.10s，待补 | 未验 |
| 9 | 满300减50，每位用户限用一次，无用户历史 | USER_HISTORY 候选，needs_review，无确认漏洞 | 符合 · boundary_probes_and_missing_history | 符合 · missing_user_and_repeated_claim | 待补，缺库存案例不计入 | 未验 |
| 10 | 七天限领 1 张，已领 1 | 重复领券被复现，原子计数后通过 | 符合 · 状态组 claim | 符合 · missing_user_and_repeated_claim | 待补 | 未验 |
| 11 | 预算 50000000，已用 49999000，预占 500，释放 0 | 检出超预算发券，预占校验后通过 | 符合 · 状态组 budget | 符合 · 扩展组 budget | 待补 | 未验 |
| 12 | 库存 3，已用 2，预占 1，释放 0；再删除库存态 | stock_R4 与 user_R3 分别闭环；缺库存时保留 STOCK_STATE，整单复核 | 符合 · 状态组 stock、双违规 | 符合 · 双违规及缺态对照 | v1.2.0 双违规与缺库存 1.02min，待补 | 未验 |
| 13 | 仅新客，eligible=false、in_scope=true | 检出资格绕过，复核资格及范围后通过 | 符合 · 状态组 eligibility | 符合 · 扩展组 eligibility | 待补 | 未验 |
| 14 | 满300减50、40 元券，取 29999 / 30000 / 30001 | 实付逐项为 25999 / 21000 / 21001 | 符合 · boundary_probes_and_missing_history | 符合 · threshold_unspecified_floor_and_profit | 待补 | 未验 |
| 15 | 同一优惠，4000 分订单，无底线 | 零实付只记录 UNSPECIFIED_BOUNDARY，候选复核 | 符合 · boundary_constraints_distinguish_allowed_violation_and_unspecified | 符合 · 同第 14 项 | 待补 | 未验 |
| 16 | 最低实付 100 | MIN_PAID_VIOLATED，补丁后实付 100 | 符合 · 同第 15 项 | 符合 · 同第 14 项 | 待补 | 未验 |
| 17 | 成本 2400，明确禁止负毛利 | NEGATIVE_PROFIT_VIOLATED，抬至成本，亏损 0 | 符合 · 同第 15 项 | 符合 · 同第 14 项 | 待补 | 未验 |
| 18 | 30003 连续两次 8800 bps；33333 连续两次 8750 bps；容差 0 和 1 | 逐步半入为 23235、25520，差 +1、−1。启用最终半入后为 23234、25521，差均为 0。容差 1 均不超限 | 符合 · signed_final_rounding_and_independent_residual | 符合 · signed_rounding_and_tolerance | 待补 | 未验 |

第 18 项正差是用户多付，套利收益为 0，零基线收敛率为 `null`。以客单价 30002 生成 30003 探针时，违规价只参与攻击验证。独立正常基线 `BOUNDARY_BASELINE` 固定五组价格、成本、优惠、预期实付及退款，覆盖双折扣、满减门槛前后与毛利底线。要求修前无违规且符合预期，修后实付与退款不变且无违规才计入保留。两组修复后均保留 5/5。两项真实退化时仅保留 3/5，低于 0.80 则停止。

## 跨场景拒绝与留证

[桥接反测](../tests/test_chaos_api.py)覆盖否定、未定、仅日志补丁和同键冲突、并发重发、过期快照。日志补丁前后基数均为 3300，峰值均为 8764800，收敛率为 0%。高成本案例两轮后仍亏 1200，保留 refund 路径和 MAX_RETRY_EXCEEDED。标准退款仅核对单次退货，累计账本由 `returns` 路径验证。双违规按计划分别保留验证与模拟输入输出。复测须回传 `attack_snapshot_id`，仅在作用域内场景及版本首次受理时允许旧客户端省略。响应的 `blue_patches` 为本轮实测条款，`next_patches` 为下一轮建议。

[前端单测](../frontend/test/runtime.test.js)与[浏览器测试](../frontend/e2e/console.spec.js)检查缺请求、金额错分、规则错配、计划结果互换、顶层与明细冲突及 UX 计数错误。浏览器拒绝攻击响应时禁用导出，复测响应异常时只可导出原评估与错误。后端已降级为 `EVIDENCE_CONFLICT` 时允许导出复核报告，移除已验证标识。异常曲线不补零。

下一轮按行保留版本、脱敏输入、实际输出、缺项、试运行时间与证据位置。生产另需关联调用主体范围、原版与补丁版、工具调用、两轮终态和报告，核查拒绝、超时、断流与重试上限。
