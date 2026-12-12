# BreakPoint API contract v1

All money values are integer CNY cents. The API executes local deterministic calculation functions only. No real orders, refunds, or production changes are performed. An API completion indicates that the supplied deterministic calculation ran; it does not claim an AgentArts workflow ran.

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

## Current integration boundary

The AgentArts account, workflow ID, credential, and reachable MCP deployment are not available in this repository. The HTTP bridge is synchronous and does not yet create or poll task IDs. This build does not call an external AgentArts runtime. It provides deterministic API/MCP endpoints and an explicit boundary so a later authenticated adapter can be added against account-verified Huawei Cloud API details. Never put a platform token in the browser or repository.
