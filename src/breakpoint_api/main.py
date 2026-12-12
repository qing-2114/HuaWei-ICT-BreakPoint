import os

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch
from breakpoint_mcp.risk import estimate_financial_exposure


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class AttackRequest(StrictModel):
    scenario_id: str = Field(min_length=1, max_length=128)
    rule_version: str = Field(min_length=1, max_length=64)
    calculation: dict
    exposure: dict | None = None


class RetestRequest(StrictModel):
    scenario_id: str = Field(min_length=1, max_length=128)
    original_rule_version: str = Field(min_length=1, max_length=64)
    patched_rule_version: str = Field(min_length=1, max_length=64)
    verification: dict


app = FastAPI(title="BreakPoint API", version="0.1.0")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/attacks")
def attack(request: AttackRequest):
    try:
        result = simulate_promo_exploit(request.calculation)
        if request.exposure is not None:
            result["exposure"] = estimate_financial_exposure(request.exposure)
        return {
            "scenario_id": request.scenario_id,
            "rule_version": request.rule_version,
            "status": "completed",
            "evidence_status": "verified" if result["exploit_gain_cents"] > 0 else "not_reproduced",
            "result": result,
        }
    except ValueError as error:
        raise HTTPException(
            status_code=422, detail={"code": "INVALID_INPUT", "message": str(error)}
        ) from error


@app.post("/v1/retests")
def retest(request: RetestRequest):
    try:
        result = verify_rule_patch(request.verification)
        return {
            "scenario_id": request.scenario_id,
            "original_rule_version": request.original_rule_version,
            "patched_rule_version": request.patched_rule_version,
            "status": "completed" if result["retest_passed"] else "needs_review",
            "result": result,
        }
    except ValueError as error:
        raise HTTPException(
            status_code=422, detail={"code": "INVALID_INPUT", "message": str(error)}
        ) from error


def run():
    import uvicorn

    load_dotenv()
    uvicorn.run(
        app,
        host=os.getenv("BREAKPOINT_API_HOST", "127.0.0.1"),
        port=int(os.getenv("BREAKPOINT_API_PORT", "8000")),
    )
