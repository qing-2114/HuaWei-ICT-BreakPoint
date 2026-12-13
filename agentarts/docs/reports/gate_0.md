# 阶段 0 验证报告 · 基线与数据契约

> 历史阶段记录，验收基线与分值保留原值。当前发布、工作流角色及独立 MCP 实测以[v1.5.2 交付核对](../../../docs/delivery_v152.md)为准。

2026-12-12 · 基线 `f644451` · Roxy · 本地复验。阶段编号沿用原分工，五组模块互不重计。

## 本阶段新增或修改

[中央契约](../../contracts/breakpoint.schema.json)、[校验器](../../contracts/validation.py)、[契约样例](../../contracts/examples/positive.json)、[基准说明](../../benchmarks/README.md)和[能力矩阵](../agentarts_capability_matrix.md)。保留评审草案及四个原始预检文件。

## 已本地自动化验证

从仓库根目录使用 Python 3.9.6 执行。

```sh
python3 agentarts/precheck/check.py
PYTHONPATH=src python3 -B -m unittest -q agentarts.tests.test_baseline agentarts.tests.test_capability agentarts.tests.test_contracts agentarts.tests.test_validation
```

预检输出 `mixed OK`、`invalid OK`、`explicit OK`。本组 `Ran 20 tests`、`OK`。两条命令退出码均为 0。全量结果见[阶段 4](gate_4.md)。

- 以 SHA-256 复核四份原预检材料。主原文、四个业务参数及种子与历史约定一致。
- 验证 27 项独立正例与 15 项反例。正式样本须带 `before/after/expected`。评审草案的 `expected=unknown` 仅适用于 `normal_draft`。
- 金额要求整数分。标识符全串匹配，严格 JSON 解码拒绝重复键、尾换行标识、非有限值和会被舍入跨界的小数。缺失种子按独立 422 正文输出。
- [验证边界](../../contracts/README.md)区分单角色样例、内部响应和浏览器投影。原始案例、正常基准、复测文件直接取自仓库 `examples/`。

## 红线自查与后续

本轮无共享 Hook 变更。只读核对 `.githooks/commit-msg` 的索引模式为 `100644`、工作区权限为 `644`。阶段 0 复验时未更改 Git 配置或提交文件。根目录审核材料不属于交付包。

- 本阶段未覆盖的控制台测试的项目包括新隔离草稿的节点权限、字段类型与结构化输出容量。
- 本阶段未覆盖的后端联调的项目包括核准样本变更流程、错误体格式及版本快照管理。
