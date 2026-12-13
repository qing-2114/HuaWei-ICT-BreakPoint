# 主案例、正常用户基准与回归分类

[v1.5.1 审查](../../docs/review_v1.5.1.md) · 此目录保留离线演示分项。线上 BRS-1.0 主例为 48.55 → 10，15 组预置基准与 37 组验收分开统计。

## 可直接运行的入口

在仓库根目录用 Python 3.9+ 执行。前两条命令通过本地 Python 函数调用清的确定性 MCP 引擎。五角色由本地代码执行，独立的 23 节点版本见[控制台记录](../cloud/README.md)。

```sh
PYTHONPATH=src python3 agentarts/workflow/offline_runner.py
python3 agentarts/workflow/offline_runner.py --retest-case examples/retest_case.json
PYTHONPATH=src python3 -B -m unittest -v agentarts.tests.test_regression
```

| 文件 | 用途 | 入口 |
| --- | --- | --- |
| [Roxy 的主案例](main_case.json) | 保存原始促销文本、演示参数及种子，原文与[预检](../precheck/runs.json)的 mixed 一致 | `attack_request`，由 `main_input()` 包入 `workflow_input.request` |
| [清的主案例](../../examples/main_case.json) | 提供 `promo-demo-001`、`v1`、原生订单 `calculation` 和模拟输入 `exposure` | `main_case`，可提交给清的 `POST /v1/attacks` |
| [清的正常用户基准](../../examples/normal_user_baseline.json) | 五组可复算的前后订单、逐项预期及项目阈值 | `normal_user_baseline`，正式复测唯一基准 |
| [清的复测案例](../../examples/retest_case.json) | 携带原版本、补丁版本和原生 `verification` | `retest_case`，用上面的 `--retest-case` 直跑，或提交给清的 `POST /v1/retests` |
| [Roxy 的评审草案](normal_user_review_draft.json) | 仅供样本设计讨论，`case_id`、`subtotal_cents`、`returned_cents` 等为业务条件，`expected` 固定为 `unknown` | 单条使用 `normal_draft`，不计入 UX |

`--input` 只读带 `scenario_id`、`rule_version`、`request` 的完整 `workflow_input`。两份同名主案例各有用途，均不能单独当作这个外层对象。

## 主案例 T0.1

原文保留 R1 满减、R2 会员折扣、R3 直播券和 R4 部分退货。原文未完整规定组合许可、执行顺序、优惠扣回、单用户限制或活动预算，Parser 保留五个缺失项。只有明确许可部分退货且不存在禁退或未知限制时才执行退款路径。许可明确而重算政策缺失时保留缺项，并展示演示假设。主案例只验证一条目标为 R4 的 `refund` 路径。以下假设仅用于该模拟。

- 业务输入 `average_order_value_cents=30000` 作为主商品单价，`cost_ratio_bps=6000` 对应成本 18000 分。另加一件 10000 分、成本 5000 分的凑单商品 `filler`。原价合计 40000 分。
- 按原价满 30000 分减 5000 分，再按 8800 基点计算会员价，最后叠加假设面额为 4000 分的直播券。补丁前退回 `filler` 按原价退款，补丁后按保留商品重新计价。
- 模拟固定 `expected_orders=10000`、`exploit_difficulty=3`、`time_horizon_hours=24`、`simulation_runs=5000`、`random_seed=20261212` 和 `budget_cap_cents=50000000`。预算上限是模拟参数，原文中的 `budget_cap` 依然缺失。仅当各预算条款均明确且独立声明无上限时关闭上限。否定、疑问和冲突表述沿用业务输入上限。关闭上限时，工具请求省略 `budget_cap_cents`。

| 本地引擎 0.1.0 的结果，金额均为分 | 原版 v1 | 补丁 v2 |
| --- | ---: | ---: |
| 实付 | 26800 | 26800 |
| 退款 | 10000 | 8800 |
| 商家净额 | 16800 | 18000 |
| 商家利润 | -1200 | 0 |
| 单笔商家亏损 `merchant_loss_cents` | 1200 | 0 |
| 套利收益 `exploit_gain_cents` | 3300 | 0 |
| 模拟敞口 P50 / P95 / 最大值 | 8253300 / 8484300 / 8764800 | 0 / 0 / 0 |
| BRS | 71 | N/A |

按清的案例，`loss_per_order_cents` 采用套利收益。单笔商家亏损用于判定补丁效果。前后同参数下最大模拟敞口收敛率为 1，即 10000 基点。所有敞口均为基于输入参数的模拟估算，不构成真实损失预测。

[演示评分分项](demo_brs.json)按资金敞口、可利用性、影响范围、证据可信度依次提供 80、60、50、90。只有匹配主请求且未另行提供分项时才自动采用，`brs_basis=demo`。引擎按 35%、25%、20%、20% 加权。补丁后没有独立分项，保留 `N/A`。

## 正常用户基准 T0.2 / T3.2

[加载器](../workflow/engine.py)读取正式文件，检查 `scenario_id` 唯一性，逐条实算 `before`、`after`，比对 `expected` 中前后实付、退款和 `preserved`。两笔订单的实付和退款同时不变才计为保留。外部列表须与核准样本及顺序完全一致。报告保存 `baseline_digest`，工具只接收 `before`、`after` 对，避免把预期值作为计算输入。

`normal-1` 至 `normal-4` 均保留。`normal-5` 的实付保持 26800 分，退款由 10000 分变为 8800 分，因此未保留。最终 4/5 得 0.80，恰好达到项目 MVP 阈值。该阈值不代表行业标准。

## 攻击回归 T3.1

[固定集](attack_regression_suite.json)共 25 组。[回归测试](../tests/test_regression.py)逐组运行两次，独立核对原文、计划、输入摘要、固定金额、候选与已确认问题的分区、工具调用顺序和终态。每组的 `case_id` 用作测试场景标识。

| 模式 | 组数 | 覆盖与预期 |
| --- | ---: | --- |
| `real_success` | 3 | `main_case`、`refund_off`、`refund_uncapped` 均复现退款路径并通过复测。最后一组关闭模拟预算上限 |
| `unreproduced` | 13 | 包含可计算但未满足证据条件的订单、缺状态的候选及暂不支持的规则。`needs_review / UNVERIFIED_RISK`，不执行复测 |
| `mixed` | 1 | `refund_and_limit` 确认退款路径，限次仍是候选。只向退款规则提出补丁，整体需复核 |
| `reject` | 8 | 无有效促销或包含越权指令。`failed / NO_PROMO_RULE`，不向 MCP 派发攻击请求 |

`mcp_inputs` 记录计划和请求骨架。`simulate_promo_exploit` 数组与计划一一对应，`null` 表示该计划不可派发。固定优惠顺序、29999 与 30000 分门槛对照、部分退款重算开关均可执行。逆序计价、零单价、用户历史次数和活动预算实时占额不在当前工具支持范围内。`refund_on` 与 `refund_off` 单独检验开关，`refund_unset` 保留缺项。`estimate_financial_exposure` 的 `loss_source` 在调度时替换成实算的 `loss_per_order_cents`。复测骨架中的 `target_rule_ids` 供核对 Diff，实际工具字段见[契约](../contracts/README.md)。
