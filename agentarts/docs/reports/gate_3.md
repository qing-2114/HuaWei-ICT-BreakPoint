# 阶段 3 验证报告 · 回归、证据与故障注入

2026-12-12 · 基线 `f644451` · Roxy · 本地复验。阶段编号沿用原分工，五组模块互不重计。

## 本阶段新增或修改

[25 组回归](../../benchmarks/attack_regression_suite.json)、[受控故障](../../workflow/stubs.py)、[审核反例](../../tests/test_audit.py)、[异常分支](../../tests/test_failures.py)、[回归断言](../../tests/test_regression.py)和[替身隔离](../../tests/test_stubs.py)。

## 已本地自动化验证

从仓库根目录使用 Python 3.9.6 执行。

```sh
python3 agentarts/precheck/check.py
PYTHONPATH=src python3 -B -m unittest -q agentarts.tests.test_audit agentarts.tests.test_failures agentarts.tests.test_regression agentarts.tests.test_stubs
```

预检输出 `mixed OK`、`invalid OK`、`explicit OK`。本组 `Ran 77 tests`、`OK`。两条命令退出码均为 0。全量结果见[阶段 4](gate_4.md)。

**已本地真实 MCP 引擎验证**。固定集保留原有 18 组并追加 7 组。逐组回放两次，独立核对原文、请求和预期金额。3 组完整通过，13 组未复现或缺少状态，1 组混合证据，8 组拒绝。混合场景仅确认退款路径，限次保留候选。成本比例 6400 基点的变体即使套利收益归零，仍有 1200 分商家亏损，第二轮结束时须转人工。

**已本地离线替身验证**。断连、超时、鉴权失败、异常 JSON、低 UX、补丁未启用、首轮残留和次轮中断覆盖不同出口。未启用补丁时两工具同时使用原订单。单独捏造非零残留损失会被拒绝。复核每轮输入输出摘要、顺序、补丁版本和决策，不能将中断伪造成重试耗尽。清除过期的复测结果。

### PR 复审补充

增加四组回归，覆盖部分退货许可和互斥限制、用户历史及剩余额度、否定或疑问形式的预算上限，以及原生复测修改优惠或遗漏补丁。四组测试首次在原提交上运行时触发 19 个子用例失败，后续又补充了未知限制、逆序用券和分句否定等用例。修订后，执行前核对退款许可、互斥与状态，关闭预算须有明确一致的依据。正式复测只允许在原订单上开启退款重算。

### 独立审核 §4.4 原命令复验

| 组 | 退出码 | 观察结果 |
| --- | ---: | --- |
| 1 | 1 | `ValueError: $: pattern mismatch`，拒绝尾换行 |
| 2 | 0 | 缺失项为 `refund_recalculation`、`user_limit`、`budget_cap` |
| 3 | 0 | `50000000 N/A failed failed`，禁止超预算 |
| 4 | 0 | `failed [] []`，虚假建议未进入报告 |
| 5 | 1 | `ValueError: $.source: unknown enum`，另有逐字段反例验证版本、来源与 UX |
| 6 | 0 | `71.0 N/A N/A`，正确保留正向控制 |
| 7 | 0 | `[True, True, False]`，区分越界陈述和否定警示 |

第 1 和 5 组原命令未捕获异常，退出 1 表示实现按预期拒绝。M1 和 M2 的针对性变异另见[阶段 1](gate_1.md)及[阶段 2](gate_2.md)。

## 红线自查与后续

不以注入的受控故障证明现实业务结果。未核准草案、缺失历史次数和预算实时占额不得生成正式通过结论。

- 待控制台实测的项目包括真实模型回放、异常节点短路、低 UX 与两轮上限的运行记录。
- 待与清联调的项目包括未支持状态字段、错误路由和不同场景快照隔离。
