# BreakPoint 促销规则攻防台

顺负责的独立静态前端。原生 ES 模块，运行时无第三方依赖。无需登录即可演示固定 Mock；API 模式仅连接项目后端。未接入真实订单。

## 本地运行与检查

在仓库根目录使用 PowerShell，实测 Windows、Node 24.15、npm 11.12、Edge 159.0.4402.55：

```powershell
cd frontend
npm.cmd ci
npm.cmd run dev
```

打开终端输出的本地地址，默认 http://localhost:5173/ 。另开终端进入 `frontend` 后运行：

```powershell
$env:BROWSER_CHANNEL='msedge'
npm.cmd run check
```

未安装 Edge 时可用 `npx playwright install chromium` 并保持 BROWSER_CHANNEL 未设置。检查按顺序执行 ESLint 零警告、Node 测试、相对路径生产构建和 Playwright，使用本地 4189 端口。2026-12-12 本地验证：5 组 Node 测试通过；1366×768、1920×1080、390×844 各 3 条流程通过。`test-results` 下保留当次截图和打印 PDF，重跑会刷新。浏览器使用拦截响应，Node 使用临时本地 HTTP 服务，不代表正式后端或生产 CORS 已验证。

## 演示与验收

1. 选择 Mock，加载案例并启动攻防。展开 R3 计算轨迹，核对固定样例净支付 150 元、预期 200 元。R2 为未验证候选。所有金额和指标均为演示假设，无真实 MCP 或 AgentArts 调用。
2. 阅读补丁 Diff，应用补丁并复测。检查 v1 → v2、剩余候选、BRS 78 → 26、模拟敞口 12000 → 1200 元、正常样本保留 9/10。导出 Markdown、JSON 或选择打印另存 PDF。复测前导出不应有通过结论。
3. 修改参数时清除旧结果；自定义输入在 Mock 下需人工复核。清空规则或输入非法金额可检查失败提示。重新加载恢复预设。切换 API 并检查请求失败后无 Mock 回退。

## 与清、Roxy 对接（方案第 9 节草案，待冻结）

`src/mock.js` 提供完整请求与响应示例，`src/api.js` 负责校验。地址留空使用同源，或填写无凭证的 HTTP(S) 服务根地址（可含路径前缀），不含 `/api/v1/chaos`。刷新回到 Mock。请求不带 Cookie 或平台密钥。

- POST `/api/v1/chaos/attack`：`scenario_type=ecommerce_promo`、`raw_rule_text` 字符串、`business_params`（客单价和预算为整数分，成本为 0–10000 基点，预计订单为正整数）、非负整数 `random_seed`。完成时需 `parsed_rules`、`vulnerabilities`、`blue_patches` 数组；有 `rule_id`、前提、步骤与工具输入输出才展示已验证。缺失证据降级候选，不应用该条补丁。
- POST `/api/v1/chaos/retest`：提交同一 `scenario_id`、`original_rule_version`、`patches`（`target_rule_id`、`after_text`）和原种子。通过要求新版本、`completed`、`passed`、补丁有效、剩余风险列表无高危、正常样本比例与 UX 一致且 ≥80%。缺失条件转人工复核。基线为零时收敛率 N/A。
- 终态带 `scenario_id`、`rule_version` 字符串和 `status`（`completed`、`needs_review`）；失败用 `failed` 与 `error.message`。可选 BRS 及分项为 0–100，小时曲线为整数分数组，缺失不补零。`queued/pending/running` 暂按 `task_id` 每 800 ms GET `/api/v1/chaos/tasks/{task_id}`，总超时 30 秒。轮询路径和字段需与清确认。

## 部署与回滚

执行 `npm run build`，将 `dist/` 内容整体发布到团队确认的静态站点，入口 `index.html`。保留上版目录以便整体切回。优先同源代理 `/api/v1/chaos/` 至后端。跨域时由后端允许实际站点 Origin、GET/POST/OPTIONS 和 Content-Type，HTTPS 页面使用 HTTPS API。演示设备上刷新入口，分别验证案例、预检、任务 ID、版本和错误，再与 Roxy 的 Trace 对照。当前未提供目标站点、真实后端或 Trace；T2.4 真实联调、T4.3 发布与团队终验仍待完成。
