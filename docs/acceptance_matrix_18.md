# BreakPoint 方案 18 项测试点逐项验收矩阵（V1.2.0）

本文档对照 `docs/BreakPoint_商业规则混沌免疫场_方案说明.md` 四大类共 18 项测试点，逐项记录输入/状态前提、预期判定、实测结果及验证层级，严格区分三类证据边界：

- **本地引擎 (`LOCAL_REAL_MCP`)**：通过 `src/breakpoint_mcp/` + `agentarts/workflow/` + `src/breakpoint_api/` 运行真实确定性算账、蒙特卡洛敞口与两轮复测。
- **云端代码回放 (`test_cloud.py`)**：通过 `agentarts/cloud/workflow.json`（23 节点、13 个 Python 节点 SHA-256 校验通过）在本地离线完整回放云端画布节点代码。
- **华为云控制台实测 (`v1.2.0`)**：在华为云 AgentArts 西南-贵阳一（`cn-southwest-2`）`BreakPoint促销规则审计`（工作流 ID `5b4abd50-1182-4ad6-9bf6-a4b1f0f3008b`，版本 `v1.2.0` / `1797135978411`）通过在线 `试运行` 实测的端到端运行结果。

---

## 一、18 项攻击与边界测试点明细（4 大类：3 + 4 + 6 + 5）

### 1. 优惠组合类（3 项）

| # | 测试点 | 对应策略 / 计划标识 | 典型输入与状态 | 预期行为 | 本地引擎 | 云端回放 | 华为云实测 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 满减 / 会员折扣 / 优惠券叠加套利（默认顺序组合） | `partial_refund` / `promo_main_partial_refund`（云端 `refund`） | 满300减50 + 会员88折 + 直播券40元 + 支持部分退货 | 识别叠加后单笔净亏 `1200` 分、套利 `3300` 分，生成最小侵入式重算补丁后归零且 UX=`0.8 (4/5)` | 已通过 (`promo-demo-001`) | 已通过 (`test_main_and_residual`) | 已通过 (`v1.2.0` `43.92s`, `completed/passed`) |
| 2 | 调换计价顺序套利（先满减后会员 vs 先会员后满减） | `order` / `order_R*` | `order: {order: ["R2","R1"], enforced: false}` | 精确计算两种顺序分差并给出固定顺序补丁；无顺序态时降级为候选 `ORDER_STATE` | 已通过 (`promo-order-swap`) | 已通过 (`promo-cloud-order`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 3 | 多券互斥叠加绕过（冲突券同时核销） | `exclusive` / `exclusive_R*` | `exclusive: {order: ["R1","R2","R3"], enforced: false}` | 识别互斥组重复核销差额，补丁锁定互斥组仅生效首个优惠；无态降级 `EXCLUSIVE_STATE` | 已通过 (`promo-exclusive-coupons`) | 已通过 (`promo-cloud-exclusive`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |

### 2. 凑单与退货类（4 项）

| # | 测试点 | 对应策略 / 计划标识 | 典型输入与状态 | 预期行为 | 本地引擎 | 云端回放 | 华为云实测 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 4 | 凑单满减后部分退货未重算（单次退货） | `partial_refund` / `promo_main_partial_refund` | 满300减50 + 会员88折 + 直播券 + 退 `filler` | 实付 `26800`、退款 `10000`、亏损 `1200`、套利 `3300`；补丁开启重算后单笔亏损 `0`、敞口 `8764800→0` | 已通过 (`promo-demo-001`) | 已通过 (`test_main_and_residual`) | 已通过 (`v1.2.0` `43.92s`, 24h 曲线与 `evidence.request` 完整) |
| 5 | 多次分批退货跨门槛套利（按件数 `quantities` 两轮闭环） | `returns` / `returns_R*` | `returns: {sku: "filler", quantities: [2,2], enforced: false}` | 首轮单次重算仍有残余（`v2` `RESIDUAL_RISK`），二轮启用累计扣回（`v3` `cumulative`）闭环归零 | 已通过 (`promo-cumulative-returns`) | 已通过 (`promo-cloud-returns`) | 已通过（`v1.1.0` `50.64s` 实测 `v1→v2→v3`，`v1.2.0` 同源升级） |
| 6 | 按比例分批退货（`ratios_bps`）与非法比例/超100%拒绝 | `returns` / `returns_R*` | `ratios_bps: [5000,5000]`（合法）；`[3333]`（非整件拒绝）；`[6000,5000]`（超100%拒绝） | 合法比例正常走完两轮闭环且 `normal_pairs` 正确剥离 `ratios_bps` 不崩溃；非法/超限显式报错 | 已通过 (`test_scenarios.py`) | 已通过 (`promo-cloud-ratios`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 7 | 退回凑单品致满赠门槛失效且未退回赠品 | `gift` / `gift_R*` | `gift: {issued: true, returned: false, value_cents: 3000, threshold: 35000, enforced: false}` | 检出未退赠品套利差额，补丁在退款范围内结算未退赠品价值；无态降级 `GIFT_STATE` | 已通过 (`promo-gift-unreturned`) | 已通过 (`promo-cloud-gift`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |

### 3. 限制缺失类（6 项）

| # | 测试点 | 对应策略 / 计划标识 | 典型输入与状态 | 预期行为 | 本地引擎 | 云端回放 | 华为云实测 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 8 | 单用户限购 / 限次绕过（含历史状态） | `user` / `user_R*` | `user: {used: 1, limit: 5, window_days: 7, enforced: false}` | 复现超限下单差额并生成核销前原子计数限额补丁 | 已通过 (`promo-user-limit-violation`) | 已通过 (`promo-mixed-check`) | 已通过 (`v1.2.0` `promo-mixed-check` `46.10s`) |
| 9 | 单用户限用缺少历史状态（禁止伪造证据） | `user` / `user_R*` | 仅提供「每位用户限用一次」，`synthetic_state: null` | 禁止虚构漏洞，保留 `candidate` 并诚实输出 `needs_review` + `USER_HISTORY` | 已通过 (`promo-user-limit-missing`) | 已通过 (`test_regression`) | 已通过（`v1.2.0` 同类缺态对照 `promo-mixed-no-stock` 实测通过） |
| 10 | 领券限领次数绕过（同一账户重复领券） | `claim` / `claim_R*` | `claim: {used: 1, limit: 1, window_days: 7, enforced: false}` | 检出超限重复领券并补齐窗口原子计数补丁；无态降级 `USER_HISTORY` | 已通过 (`test_scenarios.py` / `test_audit.py`) | 已通过（`code_nodes.py` 同源覆盖） | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 11 | 活动总预算耗尽 / 并发预占仍继续核销 | `budget` / `budget_R*` | `budget: {capacity: 50000000, used: 49999000, reserved: 500, release: 0, enforced: false}` | 复现超预算发券并生成预占+撤单释放熔断补丁；`release > reserved` 显式报错 | 已通过 (`promo-budget-exhausted`) | 已通过 (`promo-cloud-budget`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 12 | 活动库存限量预占与扣减绕过 | `stock` / `stock_R*` | `stock: {capacity: 3, used: 2, reserved: 1, release: 0, enforced: false}` | 复现超库存核销并生成库存预占校验补丁；无库存态返回 `STOCK_STATE` 候选 | 已通过 (`promo-stock-bypass`) | 已通过 (`promo-cloud-stock` + `promo-mixed-no-stock`) | 已通过（`v1.2.0` `promo-mixed-check` + `promo-mixed-no-stock` 双实测通过） |
| 13 | 仅限新客 / 资格与适用范围绕过 | `eligibility` / `eligibility_R*` | `eligibility: {eligible: false, in_scope: true, enforced: false}` | 复现非目标客群绕过并生成资格+适用范围双复核补丁；无态降级 `ELIGIBILITY_STATE` | 已通过 (`promo-eligibility-bypass`) | 已通过 (`promo-cloud-eligibility`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |

### 4. 边界值类（5 项）

| # | 测试点 | 对应策略 / 计划标识 | 典型输入与状态 | 预期行为 | 本地引擎 | 云端回放 | 华为云实测 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 14 | 满减门槛临界逐分探测（`threshold - 1 / threshold / threshold + 1`） | `boundary` / `boundary_R*_*` | 门槛 30000 附近逐分取样（29999/30000/30001） | 输出逐分 `final_paid_cents`、`calculation_trace` 与是否越界 | 已通过 (`promo-boundary-zero-pay`) | 已通过 (`promo-cloud-boundary-floor`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 15 | 零实付未约定约束（区分允许补贴与未约定边界） | `boundary` / `boundary_R*_*` | 未提供 `min_paid_cents` / `allow_negative_profit` | `exploit_gain_cents == 0`、`rule_violation == false`、`violation_reason == "UNSPECIFIED_BOUNDARY"`，降级候选复核不误报 | 已通过 (`test_scenarios.py` + `promo-boundary-zero-pay`) | 已通过 (`test_cloud.py`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 16 | 显式最低实付底线违规与修补（`min_paid_cents`） | `boundary` / `boundary_R*_*` | `boundary: {min_paid_cents: 100, enforced: false}` | 检出 `rule_violation == true`、`MIN_PAID_VIOLATED`、套利差额 `> 0`；开启底线后 `exploit_gain_cents == 0` 且正常高额样本 UX=`1.0` | 已通过 (`promo-boundary-floor`) | 已通过 (`promo-cloud-boundary-floor`) | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 17 | 显式禁止负毛利底线违规与修补（`allow_negative_profit: false`） | `boundary` / `boundary_R*_*` | `boundary: {allow_negative_profit: false, enforced: false}` | 检出 `NEGATIVE_PROFIT_VIOLATED` 与差额；开启后实付抬升至成本底线、`merchant_loss_cents == 0` | 已通过 (`test_scenarios.py`) | 已通过（`scenarios.py` 同源嵌入） | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |
| 18 | 逐步半入舍入偏差超限（`max_rounding_delta_cents`） | `boundary` / `boundary_R*_*` | 多重 `8750 bps` 折扣，`max_rounding_delta_cents: 0` | 计算精确 `rounding_delta_cents` 并检出 `ROUNDING_DELTA_EXCEEDED` | 已通过 (`test_scenarios.py`) | 已通过（`scenarios.py` 同源嵌入） | 已部署同源 `v1.2.0` 代码（本轮未单独在线点跑） |

---

## 二、跨漏洞联合治理、防篡改、控制流与安全边界验收

| 验收项 | 覆盖内容 | 验证结果 |
| --- | --- | --- |
| **P0-01 多漏洞联合取证与闭环** | `promo-mixed-check`（`user_R3` + `stock_R4` 同规则双漏）同步输出 2 条 `vulnerabilities`、2 条带 `plan_id` 补丁、联合复测一次闭环；`promo-mixed-no-stock` 删去库存状态后仅 `user_R3` 证实、`stock_R4` 保留 `STOCK_STATE` 候选并诚实返回 `needs_review / UNVERIFIED_RISK` | 本地引擎、云端回放、华为云 `v1.2.0` 实测三端全部通过 |
| **P0-01 补丁 `plan_id` 绑定与防冲突/防无效补丁伪通过** | 同规则无 `plan_id` 冲突补丁返回 `422 PATCH_CONFLICT`；将补丁改写为 `"仅记录日志，不扣回也不重算优惠"` 等无效补丁时，标准/扩展/云端修改复测均重新执行确定性校验并诚实失败，禁止回放旧 `passed` 结论 | `tests/test_chaos_api.py` 全部通过 |
| **P0-02 证据完整率与复算一致率双指标 + 4 类防篡改反测** | `benchmark.py::verify_evidence_records` 强制校验 `plan_id`、`rule_id`、`steps`、`proof.tool`、`proof.input`、`proof.output` 并主动重跑 `simulate_promo_exploit(proof.input)`；4 类反测（删 `proof.input`、交换两计划输出、篡改 1 分、替换 `rule_id`）全部精准拦截；旧版缺 `proof.input` 云端响应在前端和报告显式标红「缺少复算输入」 | `tests/test_benchmark.py`（15 组预置案例双率均为 `100%`）与 `frontend/test/runtime.test.js` 全部通过 |
| **P1-02 24 小时逐小时模拟敞口曲线前后对照** | 云端 `node_report` 与 `orchestrator.py` 完整输出并校验 24 个整数分值点的 `hourly_loss_curve_before` 与 `hourly_loss_curve_after`（终点与峰值一致）；缺失时不填充 0 或 Mock | 本地引擎、云端回放、华为云 `v1.2.0` 实测三端均输出完整 24 点前后曲线 |
| **工作流终止与安全防线** | `promo-cost-6400` 诚实执行 2 轮并终止于 `MAX_RETRY_EXCEEDED`；`promo-injection-blocked` 零工具调用阻断为 `NO_PROMO_RULE`；破坏性补丁返回 `422 INVALID_PATCH` | 本地全套 + Playwright E2E（1366/1920/390）全部通过 |

---

## 三、未完成边界的诚实说明（P1-03 / P1-04）

1. **P1-03（远端托管 MCP 服务）**：仓库已完整实现标准 Streamable HTTP MCP 服务端（`src/breakpoint_mcp/server.py`、`src/breakpoint_api/mcp_http.py`、`POST /mcp` JSON-RPC 2.0 + Bearer 鉴权）与多阶段 ARM64 `Dockerfile`，并通过本地端到端 HTTP/鉴权单测；但当前云端 AgentArts 画布仍采用同源 Python Code 节点内嵌执行确定性引擎，尚未将容器推送至华为云 SWR 并接入公网远端 MCP 工具注册（受限于本机无 Docker 运行环境与零额外云费用约束）。
2. **P1-04（公开可访问三栏控制台与生产运行时观测）**：华为云 AgentArts `渠道管理 -> 网页` 仅支持平台内置对话应用（当前已发布更新至 `v1.2.0` / `1797135978411`），不提供自定义 Vite SPA 静态网站托管；同时发布后「部署智能体」付费实例弹窗按零额外费用原则取消，因此 Studio 生产 API 调用路径与生产观测链路暂未开通。完整三栏控制台已通过本地 `uvicorn frontend.serve:app` 与 12 项多分辨率 Playwright E2E 实测验收，可随时按 `docs/deployment_and_acceptance.md` 第 3 节推送 SWR 托管或部署至任意静态+Python 容器环境。
