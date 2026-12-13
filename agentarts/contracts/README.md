# AgentArts 本地集成契约 v2

[v1.5.2 审查](../../docs/review_v1.5.2.md) · 此处为角色契约。在线服务的版本字段、评分口径和通道行为见[接口说明](../../docs/api-contract.md)。

[中央 Schema](breakpoint.schema.json)采用 Draft 2020-12，默认根为 `workflow_input`。其他入口通过 `#/$defs/<名称>` 选择。对象拒绝未声明的字段，必填项按各定义的 `required` 和条件分支执行。[标准库校验器](validation.py)只支持项目所用的关键字，遇到重复键、非有限数、有精度损失的浮点字面量、布尔或小数冒充整数、标识符尾换行时拒绝。使用 `loads` 解析单个完整 JSON 文档，不自动剥离 Markdown。

## 使用哪一组输入

| 用途 | 文件或入口 | 如何验证 |
| --- | --- | --- |
| 原生计算接口 | [主案例](../../examples/main_case.json)、[正式基准](../../examples/normal_user_baseline.json)、[复测案例](../../examples/retest_case.json) | 分别用 `main_case`、`normal_user_baseline`、`retest_case`。清的 HTTP 路由是 `POST /v1/attacks` 和 `POST /v1/retests`，见[接口说明](../../docs/api-contract.md) |
| 单角色契约 | `agents/<角色>/examples/*.json` 中的 `input`、`output` | 先验 `<角色>_input` 和 `<角色>_output`，再调用 `check_role`。标准、边界、缺证或拒绝样例各自独立，不跨文件拼接运行 |
| 按定义检查 | [正例](examples/positive.json)与[反例](examples/negative.json) | 正例按名称索引。`workflow_output`、`attack_response`、`retest_response` 对应同一次断连演练，其余条目独立校验。反例的 `path` 标识被破坏的字段 |
| 端到端工作流 | `workflow_input` → `workflow_output` | 在仓库根运行默认命令。`--input` 接收完整的 `scenario_id`、`rule_version` 和 `request`。`request` 是 [attack_request](../benchmarks/main_case.json) |
| 桥接层内部 | `attack_request`、`attack_response`、`retest_request`、`retest_response` | [project()](../workflow/api.py) 从报告生成服务端快照，供可信侧校验、存储、续接 |
| 拟议工作流请求与响应 | [五组前端样例](examples/frontend/)中的 `action`、`request`、`response` | `frontend()` 生成展示字段，按 `POST /api/v1/chaos/attack` 和 `POST /api/v1/chaos/retest` 的预期回放。清当前的计算 API 尚未提供这两条路由 |

[角色展平脚本](../scripts/flatten_schemas.py)生成各角色目录内的 `input.flat.json` 和 `output.flat.json`，可逐份独立粘贴，不依赖外部文件。`schema.json` 仍保留中央引用供本地维护。平台字段长度及校验能力待华为云控制台实测。

```sh
PYTHONPATH=src python3 agentarts/workflow/offline_runner.py
python3 agentarts/workflow/offline_runner.py --retest-case examples/retest_case.json
python3 agentarts/workflow/offline_runner.py --disconnected
node agentarts/scripts/check_frontend.mjs
```

第一条运行本地五角色代码和真实引擎。第二条只验证原生复测请求与正式基准。第三条预期退出 1，返回 `needs_review / MCP_NOT_CONNECTED`。最后一条在 Node 中分别加载历史工作流消费者与当前计算 API 请求函数，检查旧格式回放通过且现有 v1 拒绝混用。

## 四工具原生契约

[绑定配置](../workflow/mcp_binding.json)固定引擎版本 0.1.0。[本地传输](../workflow/engine.py)验证仓库源码路径与项目版本，直接调用 `breakpoint_mcp.promo` 和 `breakpoint_mcp.risk`。Python 3.9+ 无需安装第三方包。清的 `breakpoint-mcp` 使用 Python 3.11+ 和 MCP 依赖，stdio 的单个参数为 `payload`。配置中的 stdio 和 HTTP 端点默认关闭。每个工具用全名加 `_input`、`_output` 查找定义。

| 工具 | 请求 | 返回与关键约束 |
| --- | --- | --- |
| `simulate_promo_exploit` | `currency=CNY`，`items` 逐件提供 `sku`、`unit_price`、`quantity`、`cost`。`promotion_rules` 按 `threshold_off → member_rate → coupon` 排序。`exploit_action=partial_refund`，`refund_sku` 指向原商品，`refund_policy.recalculate_or_claw_back_benefit` 为布尔值 | `valid`、`final_paid_cents`、`refund_cents`、`merchant_net_cents`、`merchant_profit_cents`、`merchant_loss_cents`、`exploit_gain_cents`、`calculation_trace`、`assumptions`。工作流只接受与 Parser 相同的 R 编号，屏蔽敏感 SKU。净额和利润允许负数。仅 `valid=true` 尚不足以认定漏洞 |
| `estimate_financial_exposure` | `loss_per_order_cents`、`expected_orders`、`exploit_difficulty`、`has_budget_cap`、`time_horizon_hours`、`simulation_runs`、`random_seed`。启用上限须传 `budget_cap_cents`，关闭时禁止传入 | `p50_loss_cents`、`p95_loss_cents`、`max_loss_cents`、`hourly_series`、`simulation_parameters`、`estimate_type`、`assumptions`。关闭预算时参数回显中的上限为 `null`。前后只替换单笔模拟输入，其余参数及种子一致 |
| `verify_rule_patch` | `attack_before`、`attack_after`、`normal_user_scenarios` 中的 `before` / `after` 对。`ux_threshold` 原生可省略，默认 0.80，工作流显式传入 | `patch_effective`、`retest_passed`、`ux_threshold`、`post_patch_loss_cents`、`remaining_attack_paths`、`normal_user_scenarios_total`、`normal_user_scenarios_preserved`、`ux_preservation_score`、`calculation_trace`。原生复测案例只允许将原订单的重算开关从关闭改为开启，禁止删除或改写优惠。单笔商家亏损与全量敞口分开。残留路径使用退货 SKU，工作流映射回原 `plan_id` |
| `calculate_risk_metrics` | `financial_exposure_score`、`exploitability_score`、`impact_scope_score`、`evidence_confidence_score` 对应内部 `exposure`、`exploitability`、`scope`、`confidence`。`loss_before_cents` 与 `loss_after_cents` 成对提供 | `brs_score`、`brs_components`、`brs_weights`、`exposure_reduction_rate`。四项 0–100 分按 35%、25%、20%、20% 加权，缺项不评分。补丁前敞口为零时收敛率为 `N/A` |

金额一律为人民币整数分，包括原生 `threshold`、`discount`、`amount`、`unit_price` 及 `cost`。`rate_bps` 与业务成本比例使用基点。单笔亏损用于复测，主案例敞口按套利收益模拟，详见[基准口径](../benchmarks/README.md)。资金敞口是基于输入参数的模拟估算，不构成真实损失预测。

## 来源、证据与校验

- **已本地真实 MCP 引擎验证**。`LOCAL_REAL_MCP` 是默认引擎通道。检查 `trace` 或浏览器 `tool_calls` 才能确认某一阶段实际执行了哪些工具。`trace_ref` 形如 `local:promo-demo-001`，只用于本地关联。
- **已本地离线替身验证**。显式注入测试角色、替换传输或断连演练使用 `LOCAL_TEST_HARNESS_ONLY`，引用前缀为 `test:`。仅 `PatchActivationFault` 演练允许 `patch_applied=false`，此时两个工具都按原订单复算。异常、超时与矛盾结果不得回填模型估算值。
- **待华为云控制台实测**。本地结果不能证明远端连接、身份验证、模型输出、云端 Trace 或部署权限。

原始 `attack_plans` 保持 `unverified`。Judge 依据独立通道的原始请求、响应、摘要、工具版本、完成状态及规则和计划编号裁决。只有实算套利收益及商家亏损均为正的有效部分退货路径才可确认。`candidates` 和 `vulnerabilities` 互斥。Blue 的调查项只含 `plan_id`、`rule_id` 和 `missing_evidence_code`，由可信模板生成展示文字。

攻击阶段 `completed` 只表示评估完成。复测需要单条已确认路径、正式正常用户基准、补丁生效、无残留路径且 UX 保留分至少 0.80。低 UX 立即停止，仍有风险最多两轮，耗尽后为 `needs_review / MAX_RETRY_EXCEEDED`。内部 `rule_version` 始终指原版，`patch_version` 递增。每轮 `rounds` 与 `trace` 共同绑定补丁、验证、模拟、评分及决策。

使用以下方式同时核对原始请求、内部攻击快照与后续复测。`validate("attack_response", value)` 和 `validate("retest_response", value)` 自带语义校验，传入已留存的上下文可额外检测快照替换。仅校验 `workflow_output` 结构不足以验证 Trace。

```python
from agentarts.contracts.validation import validate_attack_response, validate_retest_response
from agentarts.workflow.api import project
from agentarts.workflow.metrics_validator import validate_report
from agentarts.workflow.offline_runner import main_input, run

payload = main_input()
report = run(payload)
validate_report(report, expected_input=payload)
attack = project(report, "attack")
validate_attack_response(attack, expected_input=payload)
validate_retest_response(project(report, "retest"), expected_input=payload, attack=attack)
```

缺少种子等非法输入在内部返回 `failed / INVALID_INPUT`，未知值为 `N/A`。[http_response()](../workflow/api.py) 对此建议返回 HTTP 422 的 `invalid_input_response`，仅含 `detail.code` 和 `detail.message`，不补造种子。清的 FastAPI 顶层请求格式错误另遵循框架校验响应。

## 五组可回放的浏览器样例

全部使用场景 `promo-demo-001`、原版 `v1` 和种子 `20261212`。每个变体必须使用各自的业务参数快照。

| 交换文件 | 预期 | 依据 |
| --- | --- | --- |
| [攻击完成](examples/frontend/attack_completed.json) | `completed` | 真实引擎，展示 R4 证据及首轮条款，尚无复测结论 |
| [复测通过](examples/frontend/retest_completed.json) | `completed / passed` | 承接上一行的首轮补丁，`original_rule_version=v1`、`rule_version=v2`，保留 4/5 |
| [证据不足](examples/frontend/attack_unverified_risk.json) | `needs_review / UNVERIFIED_RISK` | 注入未复现响应，保留候选，不生成实算敞口 |
| [达到上限](examples/frontend/retest_max_retry_exceeded.json) | `needs_review / MAX_RETRY_EXCEEDED` | 真实引擎，主商品成本比例改为 6400 基点，两轮后仍有单笔亏损。不可串用 6000 基点的攻击快照 |
| [超时](examples/frontend/attack_mcp_timeout.json) | `failed / MCP_TIMEOUT` | 注入超时，旧版请求函数在字段校验前抛出错误 |

浏览器端用 `null` 表示未测，`0` 表示已计算的零值，空数组表示该列表无记录。小时曲线投影为最大累计敞口整数分数组，`exposure_reduction_rate` 为比例。`exposure_reduction_bps` 为有符号基点，负值允许。绝对值不超过 `Number.MAX_SAFE_INTEGER`（`2**53 - 1`）时发送整数，超出时由 `serialize_bps` 发送十进制字符串。需精确计算时以字符串或 `BigInt` 处理，避免经 `Number` 再转换。

## 预检兼容

[原预检](../precheck/README.md)保留 `query` 与 `raw_output` 的历史协议。三例中的 `parsed_rules`、`missing_fields`、`assumptions` 按原文核对。历史候选缺少当前工具参数和完整前置条件，只作为待调查线索。原有漏洞、补丁及复测状态保持不变。
