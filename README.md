# BreakPoint

BreakPoint is a deterministic promotion-rule attack and patch-retest MVP. The repository currently contains the local Python MCP calculation tools and synchronous HTTP bridge. External AgentArts runtime orchestration remains an integration step requiring account-verified endpoint details and credentials.

## Setup

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
Copy-Item .env.example .env
breakpoint-api
```

The API listens on `127.0.0.1:8000` by default. `GET /health` checks readiness. Interactive OpenAPI docs are available at `/docs`.

Run the MCP server over stdio with:

```powershell
breakpoint-mcp
```

The four MCP tools are `simulate_promo_exploit`, `estimate_financial_exposure`, `verify_rule_patch`, and `calculate_risk_metrics`.

## Verification

```powershell
python -m pytest -q
ruff check src tests
ruff format --check src tests
python -m compileall -q src tests
```

Fixed examples are in [`examples`](examples). API request/response shapes, validation errors, and the external integration boundary are described in [`docs/api-contract.md`](docs/api-contract.md). The full responsibility split and acceptance criteria are in [`docs/三人分工安排.md`](docs/三人分工安排.md).
