# AgentArts 能力核验矩阵 · v1.5.2

同日 22 时，独立草稿用 MaaS 同版 DeepSeek 执行[五次复测](reports/solution_audit.md)，五角色共 25 项判断与程序核对一致。

v1.5.2 的生产工作流采用 23 个节点，内联 Python 计算。桥接层按相同请求调用独立 MCP，5 组生产样本共 35 条回执。见[版本审查](../../docs/review_v1.5.2.md)。

西南-贵阳一。先列 12 月 12 日的预检原始记录，后表按 12 月 13 日的[画布清单](../cloud/README.md)与[联调归档](../../tools/receipts_v152.json)逐项核验。平台入口与文档不能替代本项目的调用记录。

## 历史基线

根据[预检说明](../precheck/README.md)和[原始转录](../precheck/runs.json)，任务型工作流已配置开始节点 String `query` → 大模型 DeepSeek-V4.1-Flash-1017（当时为限额体验）→ 结束节点 `result` 引用 `raw_output`。模型合并执行 Parser 与 Red，返回内容为 JSON 的文本。以下三次试运行均完成平台执行，业务结论须单独读取。

| 案例 | 业务状态 | 规则数 | 未验证候选数 | 原因 | 单次耗时 |
| --- | --- | ---: | ---: | --- | ---: |
| mixed | needs_review | 4 | 3 | MCP_NOT_CONNECTED | 12.56 s |
| invalid | failed | 0 | 0 | NO_PROMO_RULE | 7.36 s |
| explicit | needs_review | 5 | 3 | MCP_NOT_CONNECTED | 25.25 s |

三例均无已验证漏洞或补丁，复测为 `not_run`。mixed 仅部分说明叠加关系，explicit 未缺字段仍需核对执行行为。用 `python3 agentarts/precheck/check.py` 复查转录结构，范围仅为已本地自动化验证，不能据此评价模型稳定性。

### 本次 Safari 只读核对（历史预检阶段）

同区域管理页显示预检为任务型、开发中、未提交，画布仍为开始 `query` → 大模型 `raw_output` → 结束 `result`。工作流列表的导入菜单含「导入AgentArt DSL」「导入Dify DSL」。原生导入对话框标示 `.jsonl` 且不超过 128 MB，已取消，未上传。该限制只说明工作流 DSL 文件入口。同扩展名的知识库 JSONL 属于卡片数据，不能按工作流 DSL 上传，知识文档的 Markdown 格式已在独立入口核对。

[三库记录](kb_console_check.md)区分管理页独立命中测试与工作流主例准入卡。KB-B 的索引已更换为 v1.1。

## 逐项核验

| 能力 | 证据范围 | 实际结果 | 使用限制 |
| --- | --- | --- | --- |
| 开始 → 大模型 → 结束 | 历史预检 | 三次 query 的结构与原因可复验 | 仅用来回查早期草稿 |
| 试运行调用详情 | 历史预检 | mixed 开始 3 ms、大模型 12.51 s、结束 17 ms | 不能证明持久化能力 |
| 工作流 DSL 导入 | 导出核对 | 原生 JSONL 回导对齐 23 个节点及资源绑定 | 没有从零导入的复建记录 |
| 多 Agent 与工作流编排 | 生产归档 | 5 个 LLM 角色共用一个模型服务，主例五角色匹配 | 缺少用户历史时只记录解析和攻击匹配 |
| MCP 节点 | 桥接层 | 按相同计划和轮次独立复算，35 笔回执 | 画布无原生 MCP 节点 |
| HTTP 请求节点 | 桥接层 | 服务端调用生产工作流和独立 MCP | 正式画布无 HTTP 节点，独立测试草稿返回 AgentArts.101745 |
| 知识检索节点 | 生产归档 | 3 个检索节点，主例 B、A、C 各准入 5 张卡 | 检索命中不能证明每张卡均适用 |
| 条件判断 | 代码逻辑 | 指令干扰输出 NO_PROMO_RULE，工具回执为零 | 不推断原生条件节点权限 |
| 有界循环 | 代码逻辑 | 主例一轮通过，64% 成本率两轮仍亏损 | 无原生循环节点，达到上限转人工 |
| 代码节点 | 生产归档 | 13 个 Python 节点摘要与快照一致 | 仅覆盖清单中的运行逻辑 |
| InvokeRuntime API 鉴权 | 生产归档 | 未带凭据为 401，临时联调有 5 组终态 | 临时部署与供应商鉴权已撤销 |
| 流式响应 | 生产归档 | SSE 终态由桥接层解析 | HTTP 200 单独不能证明业务通过 |
| 异步调用 | 桥接层 | 前端轮询服务端任务，会话隔离返回 404 | 无平台原生轮询结论 |
| 网页发布与有效期 | 自研指挥台 | 本机公网采样 24 + 30 组，另有北京四至贵阳一的 [Linux 复测](reports/solution_audit.md) | 未用平台临时分享页证明持续在线 |
| Trace 导出 | 应用归档 | 用请求、计划、轮次、输入输出摘要关联 | 未导出平台原生 Trace |

## 官方接口与复核依据

- [循环节点](https://support.huaweicloud.com/lowcode-agentarts/agentarts_05_0068.html)描述平台节点。本项目使用代码实现轮次上限。
- [InvokeRuntime](https://support.huaweicloud.com/api-agentarts/InvokeRuntime.html)与[响应事件](https://support.huaweicloud.com/api-agentarts/agentarts_07_0056.html)用于核对结束事件及业务 JSON。缺少终态、错误事件或不合法输出均须停止。
- [发布并部署工作流](https://support.huaweicloud.com/lowcode-agentarts/agentarts_05_0053.html)说明平台渠道。比赛现场入口和结果范围按[部署与验收](../../docs/deployment_and_acceptance.md)核对。
