# 阶段 2 验证报告 · 本地引擎与工作流

> 历史阶段记录，验收基线与分值保留原值。当前发布、工作流角色及独立 MCP 实测以[v1.5.2 交付核对](../../../docs/delivery_v152.md)为准。

2026-12-12 · 基线 `f644451` · Roxy · 本地复验。阶段编号沿用原分工，五组模块互不重计。

## 本阶段新增或修改

[引擎](../../workflow/engine.py)、[适配器](../../workflow/adapter.py)、[绑定](../../workflow/mcp_binding.json)、[运行器](../../workflow/offline_runner.py)、[指标校验](../../workflow/metrics_validator.py)、[规格](../../workflow/workflow_spec.json)及[画布手册](../../workflow/workflow_blueprint.md)。

## 已本地自动化验证

从仓库根目录使用 Python 3.9.6 执行。

```sh
python3 agentarts/precheck/check.py
PYTHONPATH=src python3 -B -m unittest -q agentarts.tests.test_adapter agentarts.tests.test_blueprint agentarts.tests.test_engine agentarts.tests.test_metrics agentarts.tests.test_runner
```

预检输出 `mixed OK`、`invalid OK`、`explicit OK`。本组 `Ran 53 tests`、`OK`。两条命令退出码均为 0。全量结果见[阶段 4](gate_4.md)。

**已本地真实 MCP 引擎验证**。默认调用清的四个 Python 函数，核验路径和版本 0.1.0。主流程 19 个事件包含 7 个工具节点，依次为订单、模拟敞口、风险、补丁验证、补丁后订单、补丁后敞口、风险。内部基准复算和证据复核不重复登记为工作流调用。

| 主例指标 | v1 | v2 |
| --- | ---: | ---: |
| 实付 / 退款，分 | 26800 / 10000 | 26800 / 8800 |
| 商家亏损 / 套利收益，分 | 1200 / 3300 | 0 / 0 |
| P50 / P95 / 最大模拟敞口，分 | 8253300 / 8484300 / 8764800 | 0 / 0 / 0 |
| BRS | 71 | N/A |

使用 10000 单、24 小时、5000 次、种子 20261212、50000000 分预算。按清的样例用套利收益模拟敞口，收敛率为 1。BRS 采用 80、60、50、90 演示分项，后测缺分项。正常样本保留 4/5，达 0.80，首轮通过。

**已本地离线替身验证**。M2 在内存移除非退货退款限制时，独立业务用例确实失败。M1 覆盖分区映射、种子路径、错误的额外工具字段、恒真通过条件与 Judge 前回退。断连、错误、无证据分支均不能复测通过。

## 红线自查与后续

工具值和模拟参数均复核。Trace 摘要只支持一致性重放，不能验证远端身份。敞口为参数模拟，不构成真实损失预测。stdio 与 HTTP 配置默认关闭。

- 本阶段未覆盖的控制台测试的项目包括远程工具节点、条件表达式、循环与失败出口、云端调用记录。
- 本阶段未覆盖的后端联调的项目包括受权端点、超时与取消、分段续接和并发幂等。
