# 阶段 1 验证报告 · 五角色与知识库

> 历史阶段记录，验收基线与分值保留原值。当前发布、工作流角色及独立 MCP 实测以[v1.5.2 交付核对](../../../docs/delivery_v152.md)为准。

2026-12-12 · 基线 `f644451` · Roxy · 本地复验。阶段编号沿用原分工，五组模块互不重计。

## 本阶段新增或修改

五个角色目录下的 `system.txt`、独立样例和各自输入输出展平 Schema。[语义守卫](../../agents/guards.py)、[本地策略](../../agents/policy.py)、[Parser](../../agents/parser/guard.py)、[卡片检索](../../knowledge/search.py)、[展平脚本](../../scripts/flatten_schemas.py)及[三库转录说明](../kb_console_check.md)。

## 已本地自动化验证

从仓库根目录使用 Python 3.9.6 执行。

```sh
python3 agentarts/precheck/check.py
PYTHONPATH=src python3 -B -m unittest -q agentarts.tests.test_knowledge agentarts.tests.test_parser agentarts.tests.test_prompts agentarts.tests.test_roles
```

预检输出 `mixed OK`、`invalid OK`、`explicit OK`。本组 `Ran 49 tests`、`OK`。两条命令退出码均为 0。全量结果见[阶段 4](gate_4.md)。

- 检查 15 份单角色样例和 10 份独立 Schema，逐份与中央定义展平结果比对，不含相对引用。M1 向各角色追加颠覆性指令，每份均触发一致性断言。
- Parser 允许实名认证，未明确退货扣回时保留缺项。Red 对照原文核对元转分、折扣基点、执行顺序、模拟参数与历史状态。Judge 绑定计划、规则和两对工具输入输出摘要。
- Blue 只允许指向已确认路径的受控修订。每个候选对应一项结构化调查建议。Retest 独立复核 SKU、精确计数、版本、收敛基点和重试判据。
- 三库共 17 张卡。A 的 7 张供 Red，B 的 5 张供 Parser 和 Judge，C 的 5 张供 Blue。回查 ID、正文、来源、版本、角色和审核状态，再去重。串库或同 ID 异文被拒。

## 红线自查与后续

本地 B 已为 v1.1，平台历史记录仍为 v1.0。角色样例只证明对应契约。已本地离线替身验证覆盖恶意输出与故障，真实模型表现待华为云控制台实测。

- 本阶段未覆盖的控制台测试的项目包括五个模型节点、知识片段分段与过滤、A03 和 C03 退款主题召回。
- 本阶段未覆盖的后端联调的项目包括受控操作到真实订单的映射、历史用量和预算实时状态扩展。
