# BreakPoint 促销规则攻防台

本地演示分两种：默认 Mock 可离线查看演示数据；“后端 API”调用仓库的 FastAPI v1 和确定性计算函数。没有调用 AgentArts，也没有连接真实订单。当前 API 只接收结构化参数，控制台直接复用仓库的固定案例，不将自由文本伪装成已解析结果。

## 启动（仓库根目录，PowerShell）

首次安装依赖并构建，实测 Python 3.14、Node 24、Edge 159：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e '.[test]'
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
```

一个进程同时提供界面和 API：

```powershell
.\.venv\Scripts\python.exe -m uvicorn frontend.serve:app --host 127.0.0.1 --port 8080
```

浏览器打开 http://127.0.0.1:8080/ ，检查 `/health` 返回 `{"status":"ok"}`。更新界面或样例后重新构建并重启。只需本机浏览器，无演示账号。不要用文件方式直接打开 HTML。

开发时可改用两个终端，在仓库根目录分别执行以下两行，打开 http://127.0.0.1:5173/ ：

```powershell
.\.venv\Scripts\python.exe -m uvicorn breakpoint_api.main:app --host 127.0.0.1 --port 8000
npm.cmd --prefix frontend run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

## 演示与故障定位

1. 选择“后端 API”，**后端地址留空**。开发服务器会代理 `/health` 和 `/v1/` 到 8000；一体部署直接使用同源路由。不要将 8000 端口填入页面，当前后端未开放浏览器跨域。
2. 启动攻防，查看 `promo-demo-001` 的 R1–R3、计算轨迹和假设。实付 268 元，退款 100 元，商家损失 12 元，超额退款 33 元。敞口模拟采用样例独立给定的每单 33 元，不能把它当成商家单笔损失或实际预测。
3. 查看固定补丁，应用并复测。v1 → v2，商家损失 12 → 0 元，正常样本保留 4/5，正好达到项目阈值 80%。只代表这组样本通过。导出 Markdown、JSON 或打印另存 PDF。后端未返回 BRS、补丁后模拟曲线或 AgentArts Trace，API 模式不显示虚构值。
4. 切回 Mock 可演示另一组预设（9/10），修改输入清空旧结果，自定义规则标为待复核。刷新后回到 Mock。

真实请求按 [v1 契约](../docs/api-contract.md) 同步 POST `/v1/attacks` 和 `/v1/retests`，分别使用 [主案例](../examples/main_case.json) 与 [复测案例](../examples/retest_case.json)，30 秒超时。404 先确认使用新版本、地址留空及代理路径；5xx 先查 8000 服务；422 检查示例和后端版本。独立托管时将 `frontend/dist` 放到站点根目录，同源转发 `/v1/` 与 `/health`；若指定其他服务根地址，不含 `/v1`，需另行配置 HTTPS、允许站点来源和 POST/OPTIONS、Content-Type。站点权限由托管环境控制，不向浏览器传平台密钥。回滚时切回匹配的上一版静态目录与服务。

## 验证与交接

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\ruff.exe check src tests frontend/serve.py
.\.venv\Scripts\ruff.exe format --check src tests frontend/serve.py
.\.venv\Scripts\python.exe -m compileall -q src tests frontend/serve.py
$env:BROWSER_CHANNEL='msedge'
npm.cmd --prefix frontend run check
```

`check` 依次执行 ESLint、Node 测试、构建、Playwright。测试自行启动 4189 端口，使用仓库根目录 `.venv` 中的 Python。其他平台可在 frontend 执行 `npx playwright install chromium` 并不设置 BROWSER_CHANNEL。截图与 PDF 位于 `frontend/test-results`，重跑会替换。

2026-12-12：本地 Python 39 项、Node 5 组、Edge 三种视口各 4 条流程通过。正常 API 流程直连本地 FastAPI，异常测试单独模拟 404、断网、无效补丁。已验证本机同源部署和开发代理。参赛托管环境、外部演示设备、线上访问权限和 AgentArts 联调仍待团队提供并验收。
