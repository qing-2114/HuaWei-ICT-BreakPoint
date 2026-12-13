# BreakPoint API contract v1

All money values are integer CNY cents. The /v1 calculation endpoints execute deterministic functions. The /api/v1/chaos endpoints also support workflow orchestration. No real orders, refunds, or production changes are performed. An API completion indicates that the supplied deterministic calculation ran; it does not claim an AgentArts workflow ran.

## Run

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
copy .env.example .env
breakpoint-api
```

## Health

`GET /health` returns `{"status":"ok"}`.

## Attack calculation

`POST /v1/attacks`

```text
Use the complete request body in `examples/main_case.json`.
```

Returns `scenario_id`, `rule_version`, `status`, `evidence_status`, and deterministic `result`. `exposure` may contain parameters for `estimate_financial_exposure`; output explicitly identifies simulation assumptions.

## Patch retest

`POST /v1/retests`

```text
Use the complete request body in `examples/retest_case.json`.
```

The `verification` object uses `verify_rule_patch` input; use `examples/retest_case.json` as a complete request sample. A retest returns `completed` only when the patch removes merchant loss and the normal-user UX preservation score meets `ux_threshold` (default `0.80`). Otherwise it returns `needs_review`, never a successful status.

## Errors

Malformed request bodies use FastAPI validation responses. Calculation validation uses HTTP 422:

```json
{"detail":{"code":"INVALID_INPUT","message":"..."}}
```

Unknown top-level request fields are rejected. API keys are not accepted by these endpoints or returned in response bodies. `/docs` exposes the OpenAPI schema during local development.

## MCP server

`breakpoint-mcp` starts the stdio MCP server and exposes `simulate_promo_exploit`, `estimate_financial_exposure`, `verify_rule_patch`, and `calculate_risk_metrics`. Tool payload schemas and outputs are validated by the functions in `src/breakpoint_mcp`.

## Runtime and workflow contract for v1.5.2

- `GET /api/v1/chaos/runtime/status` returns `release_version`, `local_mcp` and `agentarts`. Service release 1.5.2 is independent of calculation engine 0.1.0, knowledge base B v1.1 and BRS-1.0.
- Use `POST /api/v1/chaos/attack` or `POST /api/v1/chaos/retest` for synchronous requests. Background jobs use `POST /api/v1/chaos/jobs/attack` or `POST /api/v1/chaos/jobs/retest` and `GET /api/v1/chaos/jobs/{job_id}`. Bind the retest to its original snapshot. Reusing a retest idempotency key with changed patches returns 409.
- The default `local_mcp` runs in the backend process. An explicit `agentarts_cloud` request requires server configuration. The temporary production endpoint was retired after the five recorded trials. HTTP 200 can carry `status=failed`, `AGENTARTS_NOT_CONFIGURED` and `can_retest=false`. Check the business result before offering a retest. Never send platform credentials to the browser.
- For `/v1/attacks`, inspect `refund_audit` and `evidence_status` (`verified`, `review`, `not_reproduced`). A refund difference alone cannot confirm accounting loss. For workflow results keep candidates, confirmed findings and the retest outcome separate. Preserve `EVIDENCE_CONFLICT` and `MAX_RETRY_EXCEEDED` for review.
- Compare BRS only with matching `brs_version`, `brs_basis` and complete components. BRS-1.0 uses `normalized_deterministic` with weights 35%, 25%, 20%, 20% for exposure, exploitability, scope and confidence. The main scenario gives 48.55 before and 10 after. Missing evidence does not imply zero risk.

See the [release review](review_v1.5.2.md) for tested integration boundaries.

## Promotion constraints in the chaos workflow

The attack and job endpoints bind `synthetic_state.user` to the explicit clause unit.
A quantity limit (件) uses `unit=items` and sums covered item quantities. A redemption
limit (次) uses `unit=uses` and counts one redemption for the simulated checkout.
The tool retains item counting for legacy direct user calculations without a unit.
The workflow supplies the unit explicitly. If supplied by the caller, it must agree
with the clause. The limit and historical consumption refer to the same window.
A coupon claim (张) is a separate single-claim action.

Amounts in structured inputs are integer cents. A stated activity cap must match
both the budget form and the synthetic capacity. A stated gift threshold must
match the gift state. Conflicts (`CAP_MISMATCH`, `GIFT_MISMATCH`, `LIMIT_MISMATCH`)
and ambiguous rules stay under review. The workflow may preserve other confirmed
findings but cannot sign off or retest until the conflicting input is resolved.
Change the form and state together, then start a fresh assessment.

## Optional bridge verification for AgentArts

Configure the server with both `BREAKPOINT_VERIFY_MCP_URL` and
`BREAKPOINT_VERIFY_MCP_KEY` to cross-check the original workflow replay.
The URL targets the project's stateless JSON-RPC endpoint over HTTPS
(loopback HTTP is allowed for tests). The bearer key authenticates to that
service. Keep it separate from AgentArts workflow credentials.
`BREAKPOINT_MCP_API_KEY` controls incoming requests on the MCP server.
With both verifier settings absent the existing local evidence checks remain
in effect. An incomplete pair stops the request before workflow invocation.

For eligible `agentarts_cloud` results the bridge checks the release, initializes
the matching server, then recomputes each plan and patch round plus before
and after exposure and risk. It expects JSON responses and an empty 202 or
204 acknowledgement for initialization notification. It does not consume MCP
SSE streams. Each RPC has a maximum five-second inactivity timeout, a 1 MiB
response limit and a shared 20-second budget checked between calls and chunks.
Errors and discrepancies block retesting. Missing evidence never starts a new
RPC sequence. Reusing the same retest request reads the checked snapshot.

The bridge sets `X-Request-ID` on the workflow request and on independent
calls. The API returns `trace_ref` with the agentarts prefix,
`mcp_verification` with release version and round count, and
`independent_mcp` with per-call identifiers, plan, round, tool and SHA-256
digests of canonical input and output JSON. The bridge checks both returned
representations. The UI checks receipt structure and completeness. These
records identify a bridge-side comparison of the original canvas response.
They do not demonstrate a tool call by a canvas node, authenticate an exported
file or certify a manually edited patch.

Run `npm run check` from frontend to exercise the async browser flow. Its
second server on loopback port 4188 uses synthetic votes, actual local node
code and the HTTP MCP handler. The fixture is only for tests. Use the
v1.5.1 release checkout when checking archived v1.5.1 static asset digests.

## Async workflow reliability

The runtime status field `agentarts.independent_mcp` reports `disabled`,
`configured` or `invalid`. This reflects local configuration only. Before
submitting a cloud assessment the console reads the current status from
the selected backend. An incomplete verifier configuration prevents submission.
The console expects a matching bridge version that reports this field.

Each accepted async POST returns `job_id` (job- followed by 12 lowercase hex
digits), `action` and `job_status=queued`. Every poll must match both identifiers.
Only completed jobs carry results. Only failed jobs carry task errors. The
browser retries a failed status GET up to twice in succession on a transport
interruption or HTTP 502, 503 or 504. It never retries a POST automatically.
A lost submission response can still mean the service accepted the request.

The single-process demo allows four concurrent async jobs. Excess submissions
receive HTTP 429 before snapshot replacement. It retains up to 256 jobs and
128 scenario snapshots, removing the oldest completed jobs or idle snapshots
when full. Records are eligible for cleanup on subsequent requests 30 minutes
after completion or the last successful assessment or retest. Active jobs and
pending retests are excluded from capacity and time eviction. Idempotency
records expire with their snapshot. Clients must retain the snapshot ID and
caller scope. An expired record returns HTTP 404. A replacement invalidates
the previous ID. Do not distribute this in-memory session across replicas.

The workflow reader accepts at most 4 MiB of decoded response data. It checks
elapsed time between chunks and at EOF, in addition to the HTTP inactivity
timeout. A workflow that has started needs a terminal event. Message-only
Studio streams still support structured content without workflow events.
Timeouts, malformed data and platform errors stop processing. A successfully
delivered business failure retains its original outcome.

### 生产指挥台入站认证

使用 HTTPS 工作流时，设置独立随机值 `BREAKPOINT_CONSOLE_KEY`（至少 32 个可打印 ASCII 字符，推荐 32 字节安全随机数的十六进制编码）。仅在指挥台服务和本机 `frontend/cloud.py` 代理进程配置相同值。代理固定转发到已配置的华为域名并注入 `X-BreakPoint-Access`。全部 POST 和任务查询在路由分派前鉴权，重复头或无有效配置返回 401。勿复用供应商、工作流或 MCP 凭证。健康探测仍公开。独立 MCP 使用独立进程及其原有 Bearer 配置，勿配置工作流地址。无工作流及 HTTP 回环测试不依赖生产凭证。
