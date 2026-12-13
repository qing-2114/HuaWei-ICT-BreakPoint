# BreakPoint 促销规则攻防指挥台

[v1.5.2 现场入口](../README.md#现场演示与公网验收)使用随机回环端口。下文固定端口仅用于单独启动。远端容器内的本地通道不会发起模型请求。

三栏控制台支持编辑促销规则、查看逐项证据和补丁、最多两轮复测，以及导出 Markdown、JSON 或打印为 PDF。默认选中「攻防工作流（本地真实 MCP）」。15 组预置案例使用合成订单。

## 首次构建

在仓库根目录使用 Python 3.11+ 和 Node.js 22.13（22.x 系列）或 24 LTS。以下示例使用 PowerShell，macOS 和 Linux 见[根目录快速启动](../README.md#快速启动)。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
```

## 选择运行位置

### 本机前端和本机 API

```powershell
.\.venv\Scripts\python.exe -m uvicorn frontend.serve:app --host 127.0.0.1 --port 8080
```

打开 http://127.0.0.1:8080/ 。如需在本机后端读取工作流凭证，先在仓库根目录配置本地 `.env`，再给上述命令追加 `--env-file .env`。不要把密钥写入浏览器、前端源码或提交到 Git。

### 本机前端和华为云指挥台 API

适用于已部署配套 FastAPI 容器、允许通过会话头调用的 AgentArts HTTPS 运行时。将示例地址替换为自己的指挥台调用地址。也可以在根目录 `.env` 中设置同名变量，并省略第一行。

```powershell
$env:BREAKPOINT_CONSOLE_URL = 'https://gateway.region.huaweicloud-agentarts.com/runtimes/console/invocations'
.\.venv\Scripts\python.exe -m frontend.cloud
```

打开 http://127.0.0.1:18742/ 。保持后端地址为空，代理会将你提交的规则、参数和合成状态发送到指定的华为云容器。请勿输入真实订单或个人信息。关闭进程可停止代理，云端实例继续运行。

- 代理只监听本机回环地址，从本地 `frontend/dist` 加载界面。每次启动生成新的 `X-Hw-Agentarts-Session-Id`，同一进程内复用该值。重启后请重新评估再复测。
- 目标地址格式为 `https://<网关>.<区域>.huaweicloud-agentarts.com/runtimes/<运行时名称>/invocations`，可带末尾斜杠和 `?endpoint=Latest`。不要填写分享页、工作流 URL 或令牌。代理只访问 `Latest`，不传递浏览器的 Cookie 或 Authorization。
- 允许转发健康检查、预置场景、运行时状态、基准评测、攻防及复测请求和任务查询。不提供通用代理、直接访问 `/mcp` 或额外的云端鉴权功能。

## 选择执行通道

| 页面选项 | 实际执行位置和用途 |
|---|---|
| 攻防工作流（本地真实 MCP） | 使用所选后端进程内的确定性计算引擎。在 8080 入口运行于本机，在 18742 入口运行于远端容器 |
| 华为云 AgentArts（后端桥接） | 后端异步调用已部署的工作流。运行该后端的环境需配置 `AGENTARTS_RUNTIME_URL`、对应版本和有效鉴权，详见[环境变量示例](../.env.example) |
| 同步计算 API（固定主案例 v1） | 使用仓库的[主案例](../examples/main_case.json)和[复测输入](../examples/retest_case.json)调用 `/v1/attacks`、`/v1/retests` |
| Mock 模拟（离线演示） | 使用前端内置演示数据，适合检查展示和导出 |

## 验收与排查

1. 检查当前入口下的 `/health` 是否返回 `{"status":"ok"}`。查看 `/api/v1/chaos/runtime/status`，确认 `release_version=1.5.2`，分别核实 `local_mcp.ready` 和 `agentarts.configured`。若后者为 `false`，默认通道仍可运行，工作流桥接会提示未配置。
2. 保持默认通道，选择主案例，依次点击「启动攻防」「应用补丁并复测」。预期 BRS-1.0 风险分 48.55 → 10、正常样本保留 4/5。选择累计退货案例可验证两轮复测。高成本 6400 bps 案例应在两轮后转人工复核。同一会话导出 JSON、Markdown 和打印样张，核对场景编号、复测状态、峰值和体验保留率。临时生产工作流验收已完成并撤下，详见[审查报告](../docs/review_v1.5.2.md)。
3. 点击「运行全套基准」查看 15 组明细。导出报告时，`LOCAL_REAL_MCP` 表示后端进程内计算，不能据此认定已调用独立 MCP 服务或低代码工作流。
4. 直接访问云端运行时出现 `Session ID not found` 时，改从本机代理入口打开。若遇到 401 或 403，核实运行时的访问要求和页面来源。若遇到 502，检查网关、运行时状态和上游 JSON 响应。快照过期或出现 409 冲突时重新评估。

## 开发与测试

开发模式下，在两个终端分别从仓库根目录启动本机 API 和 Vite。访问 http://127.0.0.1:5173/ ，后端地址留空。Vite 将 API 请求转至本机 8000 端口。

```powershell
.\.venv\Scripts\python.exe -m uvicorn breakpoint_api.main:app --host 127.0.0.1 --port 8000
npm.cmd --prefix frontend run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_console_proxy.py
npm.cmd --prefix frontend run check
```

`check` 依次执行 ESLint、Node 测试、构建和 Playwright。浏览器测试启动本机 4189 端口，覆盖 1366、1920、390 三种视口。可设置 `BROWSER_EXECUTABLE_PATH` 指向已安装的 Chrome，或在 frontend 目录运行 `npx playwright install chromium`。代理单测通过模拟上游验证请求范围、会话和错误处理，实际云端联调需另行执行。
