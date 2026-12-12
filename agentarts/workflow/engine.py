import re
from pathlib import Path

from agentarts.contracts.validation import loads, validate, validate_structure

try:
    from breakpoint_mcp import promo, risk
except ModuleNotFoundError as exc:
    if exc.name != "breakpoint_mcp":
        raise
    from src.breakpoint_mcp import promo, risk

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0"
SIM = "simulate_promo_exploit"
EST = "estimate_financial_exposure"
VERIFY = "verify_rule_patch"
RISK = "calculate_risk_metrics"
_MODULES = {SIM: promo, VERIFY: promo, EST: risk, RISK: risk}


def _check_engine():
    source = ROOT / "src/breakpoint_mcp"
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', project)
    if not version or version[1] != VERSION:
        raise RuntimeError("计算引擎与本地绑定版本不一致")
    for module in (promo, risk):
        filename = module.__name__.rsplit(".", 1)[-1] + ".py"
        if Path(module.__file__).resolve() != (source / filename).resolve():
            raise RuntimeError("计算引擎来源不符")


_check_engine()


def local_transport(name, request):
    if name not in _MODULES:
        raise ValueError("未知 MCP 工具")
    return getattr(_MODULES[name], name)(request)


def approved_scenarios():
    data = loads((ROOT / "examples/normal_user_baseline.json").read_text(encoding="utf-8"))
    validate_structure("normal_user_baseline", data)
    seen = set()
    for row in data["scenarios"]:
        validate("normal_approved", row)
        identifier = row["scenario_id"]
        if identifier in seen:
            raise ValueError("正式正常样本编号重复")
        seen.add(identifier)
        results = {}
        for phase in ("before", "after"):
            sim = local_transport(SIM, row[phase])
            validate(SIM + "_output", sim)
            if not sim["valid"]:
                raise ValueError("正常样本计算未完成")
            results[phase] = (sim["final_paid_cents"], sim["refund_cents"])
        expected = {
            "before_paid_cents": results["before"][0],
            "before_refund_cents": results["before"][1],
            "after_paid_cents": results["after"][0],
            "after_refund_cents": results["after"][1],
            "preserved": results["before"] == results["after"],
        }
        if row["expected"] != expected:
            raise ValueError("正式样本预期与真实引擎不一致")
    return data["scenarios"]


def check_normal(normal):
    if not isinstance(normal, list) or not 1 <= len(normal) <= 100:
        raise ValueError("正常样本数量错误")
    for row in normal:
        validate("normal_approved", row)
    if normal != approved_scenarios():
        raise ValueError("复测必须使用核准基准")


def pairs(normal):
    return [{k: row[k] for k in ("before", "after")} for row in normal]
