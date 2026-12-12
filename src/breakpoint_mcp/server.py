from mcp.server.fastmcp import FastMCP

from breakpoint_mcp.promo import simulate_promo_exploit as run_promo_exploit
from breakpoint_mcp.promo import verify_rule_patch as run_patch_verification
from breakpoint_mcp.risk import calculate_risk_metrics as run_risk_metrics
from breakpoint_mcp.risk import estimate_financial_exposure as run_exposure_estimate

mcp = FastMCP("breakpoint-chaos-mcp")


@mcp.tool()
def simulate_promo_exploit(payload: dict) -> dict:
    return run_promo_exploit(payload)


@mcp.tool()
def estimate_financial_exposure(payload: dict) -> dict:
    return run_exposure_estimate(payload)


@mcp.tool()
def verify_rule_patch(payload: dict) -> dict:
    return run_patch_verification(payload)


@mcp.tool()
def calculate_risk_metrics(payload: dict) -> dict:
    return run_risk_metrics(payload)


def run():
    mcp.run()
