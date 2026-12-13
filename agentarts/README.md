# BreakPoint · AgentArts 促销审计

[控制台 v1.5.2 的运行方式和实测记录](cloud/README.md) · [完整方案验收对照与阻断项](docs/reports/solution_audit.md)

## 本地集成

从仓库根目录执行。Python 3.9+ 可用标准库直接调用仓库内的四个确定性函数。无需云凭证或独立服务进程。

```sh
python3 agentarts/precheck/check.py
PYTHONPATH=src python3 agentarts/scripts/run_all_checks.py
PYTHONPATH=src python3 agentarts/workflow/offline_runner.py
python3 agentarts/workflow/offline_runner.py --retest-case examples/retest_case.json
```

前两条复查原始转录和全套门禁，后两条分别输出完整工作流报告与清的原生复测结果。门禁发现模块缺失、空套件、重复、跳过、失败或扫描命中时退出非零。见[验收记录](docs/reports/gate_4.md)。

## 主案例能回答什么

`promo-demo-001` 依次执行满减、会员折扣、直播券，再退回凑单商品。按未扣回优惠的演示假设，用户实付 26800 分、退款 10000 分，商家亏损 1200 分，套利收益 3300 分。开启退款重算后退款为 8800 分，后两项均为零。正式样本保留 4/5，达到 0.80，版本从 v1 进入 v2。

以下仅为离线兼容样例。线上主例按 BRS-1.0 计为 48.55 → 10，见[当前验收](../docs/review_v1.5.2.md)。

[清的主案例](../examples/main_case.json)以套利收益作为单笔模拟输入。相同种子及订单规模下，最大模拟敞口从 8764800 分降至 0。BRS 为 71，来自[演示分项](benchmarks/demo_brs.json)，补丁后缺分项，保留 `N/A`。模拟结果不构成真实损失预测。更换输入时须复核[假设与回归边界](benchmarks/README.md)。

## 验证范围

| 状态 | 可用证据 |
| --- | --- |
| 已本地真实 MCP 引擎验证 | `LOCAL_REAL_MCP` 调用 `src/breakpoint_mcp`。五角色由本地策略执行。正式复测只使用[核准基准](../examples/normal_user_baseline.json)，逐条核对预期 |
| 已本地离线替身验证 | `LOCAL_TEST_HARNESS_ONLY` 标记受控注入，含断连、超时、异常返回、低 UX、补丁未启用。执行 `python3 agentarts/workflow/offline_runner.py --disconnected` 预期返回 `needs_review / MCP_NOT_CONNECTED` 并退出 1 |
| 生产联调归档 | 工作流内联计算，桥接调用远端 MCP。五组样本共 35 条独立回执。两轮上限由代码节点控制，原生 Trace 未公开。另见[原预检及调用详情](precheck/README.md)与[三库独立命中](docs/kb_console_check.md) |

Parser 与 Red 覆盖审核过的促销语法。未支持的计价顺序、历史限次、实时预算占额等应保留候选。未知输入不得套用主例结论。指挥台默认使用后端内置引擎，显式云通道在未配置时阻断。运行 `node agentarts/scripts/check_frontend.mjs` 对照历史契约与现有 v1。已装后端测试依赖时，可运行 `PYTHONPATH=src python3 -B agentarts/scripts/check_v1.py`，用 FastAPI 实际响应回放现有前端函数。

## 交接入口

[按审核编号定位实现与回归断言](docs/reports/review_index.md)

- [单角色与工作流契约](contracts/README.md)说明独立样例、展平 Schema、API 投影和安全整数约定。
- [知识库](knowledge/README.md)、[节点规格](workflow/workflow_spec.json)、[画布手册](workflow/workflow_blueprint.md)和[工具绑定](workflow/mcp_binding.json)用于配置及核对。
- [三方差异清单](docs/sync_requests.md)列明路由和快照责任。[发布核验单](docs/publish_and_handoff.md)及[能力矩阵](docs/agentarts_capability_matrix.md)列明云端证据要求。
- [阶段 0](docs/reports/gate_0.md) · [阶段 1](docs/reports/gate_1.md) · [阶段 2](docs/reports/gate_2.md) · [阶段 3](docs/reports/gate_3.md) · [阶段 4](docs/reports/gate_4.md)按分工记录本轮复验。
