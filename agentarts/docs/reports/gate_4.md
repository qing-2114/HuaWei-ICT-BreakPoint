# 阶段 4 验证报告 · 验收与交接

> 历史阶段记录，验收基线与分值保留原值。当前发布、工作流角色及独立 MCP 实测以[v1.5.2 交付核对](../../../docs/delivery_v152.md)为准。

2026-12-12 · 基线 `f644451` · Roxy · 本地复验。阶段编号沿用原分工，五组模块互不重计。

## 本阶段新增或修改

[统一门禁](../../scripts/run_all_checks.py)、[安全扫描](../../scripts/safety_scan.py)、[浏览器回放](../../scripts/check_frontend.mjs)、[API 投影](../../workflow/api.py)、[五组样例](../../contracts/examples/frontend/)、[三方差异](../sync_requests.md)、[发布核验单](../publish_and_handoff.md)、[证据模板](../evidence/README.md)、[总入口](../../README.md)、本轮五份阶段报告和[复审索引](review_index.md)。

## 已本地自动化验证

从仓库根目录使用 Python 3.9.6 执行。

```sh
python3 agentarts/precheck/check.py
PYTHONPATH=src python3 -B -m unittest -q agentarts.tests.test_acceptance agentarts.tests.test_frontend agentarts.tests.test_handoff agentarts.tests.test_safety_scan
```

预检输出 `mixed OK`、`invalid OK`、`explicit OK`。本组 `Ran 34 tests`、`OK`。两条命令退出码均为 0。

### 全量验收

`PYTHONPATH=src python3 agentarts/scripts/run_all_checks.py` 退出 0。预检 3/3。21 个测试模块共 233 项，失败 0、错误 0、跳过 0、预期失败 0、意外成功 0。扫描命中 0。以 unittest 测试方法计数，子用例不重复累加。

| 分组 | 模块及测试数 | 通过 |
| --- | --- | ---: |
| [阶段 0](gate_0.md) | baseline 3、capability 3、contracts 6、validation 8 | 20 |
| [阶段 1](gate_1.md) | knowledge 11、parser 8、prompts 11、roles 19 | 49 |
| [阶段 2](gate_2.md) | adapter 9、blueprint 8、engine 12、metrics 13、runner 11 | 53 |
| [阶段 3](gate_3.md) | audit 17、failures 24、regression 27、stubs 9 | 77 |
| 阶段 4 | acceptance 9、frontend 8、handoff 5、safety_scan 12 | 34 |

### 补充验证

- `PYTHONPATH=src /opt/homebrew/bin/python3.12 agentarts/scripts/run_all_checks.py` 在 Python 3.12.16 下同样退出 0，233 项通过，扫描命中 0。两个版本执行同一测试集。
- 对 25 组回归逐一从原始请求校验内部 attack、retest 关联快照和两种浏览器投影。3 组完成、14 组需复核、8 组按预期拒绝。

- `PYTHONPATH=src python3 agentarts/workflow/offline_runner.py` 与 `python3 agentarts/workflow/offline_runner.py --retest-case examples/retest_case.json` 均退出 0。已本地真实 MCP 引擎验证。主案例及正式样本结果见[阶段 2](gate_2.md)。
- `python3 agentarts/workflow/offline_runner.py --disconnected` 预期退出 1，`needs_review / MCP_NOT_CONNECTED`。已本地离线替身验证。
- `node agentarts/scripts/check_frontend.mjs` 退出 0。调用顺的实际请求代码，内存替换 fetch。两个成功、两个复核，超时按预期抛错，共 5/5。尚未接通网络路由或验收界面。
- `PYTHONPATH=src /opt/homebrew/bin/python3.12 -B -m unittest tests.test_promo tests.test_risk` 退出 0，清的原测试 29/29。该解释器缺少 pytest、FastAPI、httpx、mcp 及 dotenv，未执行 `tests/test_api.py` 或启动独立 MCP 服务。此项未计入 233。
- 独立审核 §4.4 七组原命令实测详见[阶段 3](gate_3.md)。

## 红线自查与后续

仓库分支 `feat/agentarts-promo-precheck`。改动仅在 `agentarts/`。原审核材料原样保留，未加入交付目录。提交前复验时，工作区及暂存区无已跟踪差异。静态扫描无法代替截图、凭证与发布权限的人工复核。

- 本阶段未覆盖的控制台测试的项目包括新版本五角色、工作流内知识库、四工具连接、云端分支和发布核验。
- 本阶段未覆盖的后端联调的项目包括工作流路由、可达端点、鉴权与快照恢复，并与顺对齐展示、导出和超时。

## Definition of Done

勾选限于本地可复验的部分，最后一列仍待三方或平台核验。

| 分工项目 | 本地记录 | 仍缺的证据 |
| --- | --- | --- |
| 输入与解析 | [x] 原文、缺项、编号和无效输入 | 云端实际模型响应 |
| 攻击证据 | [x] 原计划与独立工具证据，候选和确认互斥 | 远端版本与关联记录 |
| 确定性计算 | [x] 原生四工具、正式基准、金额、单位和种子 | 远程协议传参及失败处理 |
| 敞口与风险 | [x] 模拟曲线、评分、收敛与零基线 | 业务分项归一化审批 |
| 补丁与回归 | [x] 受限操作、样本保留数、低 UX 拒绝 | 修订文案审批和界面展示 |
| 工作流控制 | [x] 两轮限制、异常终止与逐轮摘要 | 平台分支、循环或服务端续接 |
| 前端体验 | [x] 五组契约回放、未知值和安全整数 | 实际服务与页面联动、报告导出 |
| 部署与安全 | [x] 本地扫描、权限与部署核验清单 | 网络、费用、鉴权及发布范围 |
| 交付证据 | [x] 版本、阶段命令与预检转录 | 云端 Trace、脱敏记录和版本冻结 |

新工作流待华为云控制台实测。平台历史范围仅见[原预检](../../precheck/README.md)和[三库独立查询](../kb_console_check.md)。
