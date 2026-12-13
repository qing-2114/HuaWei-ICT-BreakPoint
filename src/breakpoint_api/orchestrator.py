import hashlib
import json
import re
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

from breakpoint_api.agentarts_client import AgentArtsClientError, invoke_workflow
from breakpoint_mcp.risk import calculate_risk_metrics

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
MAX_SAFE_INTEGER = 2**53 - 1
NA = "N/A"


def _agentarts():
    if _REPO_ROOT not in sys.path:
        sys.path.insert(0, _REPO_ROOT)
    from agentarts.agents.policy import render_suggestion
    from agentarts.workflow.api import frontend
    from agentarts.workflow.coverage import audit as run_extended_audit
    from agentarts.workflow.coverage import extended as is_extended_payload
    from agentarts.workflow.metrics_validator import reduction
    from agentarts.workflow.offline_runner import main_input, run

    return {
        "render_suggestion": render_suggestion,
        "frontend": frontend,
        "run_extended_audit": run_extended_audit,
        "is_extended_payload": is_extended_payload,
        "reduction": reduction,
        "main_input": main_input,
        "run": run,
    }


DISCLAIMER = "基于输入参数的模拟估算，不构成真实损失预测。补丁为建议草案，需业务和法务审核。"
DESTRUCTIVE_PATCH = re.compile(
    r"取消全部优惠|所有用户均不能使用任何优惠|任何订单不予退货|禁止全部退货|全面禁止退货|取消所有权益"
)
UNKNOWN_LABELS = {
    "stacking_policy": "优惠互斥条件待确认",
    "stacking_order": "优惠叠加顺序待确认",
    "refund_recalculation": "部分退货是否重算或扣回优惠待确认",
    "user_limit": "单用户参与次数待确认",
    "budget_cap": "活动条款中的预算上限待确认",
    "unknown": "未识别的条款需人工复核",
}


class OrchestratorError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 422):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _nullable(value):
    return None if value == NA else value


def _serialize_bps(value):
    if value in (None, NA):
        return None
    if isinstance(value, str):
        return value
    return value if abs(value) <= MAX_SAFE_INTEGER else str(value)


def _compute_brs_components(max_loss_cents, budget_cap_cents, verified_count, total_plans):
    if max_loss_cents is None or total_plans <= 0:
        return None, None
    cap = max(budget_cap_cents, 1)
    exposure = min(100, round(max_loss_cents * 100 / cap)) if max_loss_cents > 0 else 0
    exploitability = min(100, 30 + verified_count * 35) if verified_count > 0 else 0
    scope = min(100, 25 + total_plans * 15) if verified_count > 0 else 10
    confidence = 90 if verified_count > 0 else 40
    metrics = calculate_risk_metrics(
        {
            "financial_exposure_score": exposure,
            "exploitability_score": exploitability,
            "impact_scope_score": scope,
            "evidence_confidence_score": confidence,
        }
    )
    return metrics["brs_score"], {
        "exposure": exposure,
        "exploitability": exploitability,
        "impact": scope,
        "confidence": confidence,
    }


def _stage_statuses_attack(status, error_code, parsed_count, verified_count, patch_count):
    if error_code == "NO_PROMO_RULE":
        return [
            {"id": "parser", "name": "Rule Parser", "status": "failed"},
            {"id": "red", "name": "Red Exploit", "status": "skipped"},
            {"id": "judge", "name": "Judge", "status": "skipped"},
            {"id": "blue", "name": "Blue Patch", "status": "skipped"},
            {"id": "retest", "name": "Retest", "status": "pending"},
        ]
    if status == "failed":
        return [
            {"id": "parser", "name": "Rule Parser", "status": "done" if parsed_count else "failed"},
            {"id": "red", "name": "Red Exploit", "status": "failed"},
            {"id": "judge", "name": "Judge", "status": "skipped"},
            {"id": "blue", "name": "Blue Patch", "status": "skipped"},
            {"id": "retest", "name": "Retest", "status": "pending"},
        ]
    return [
        {"id": "parser", "name": "Rule Parser", "status": "done"},
        {"id": "red", "name": "Red Exploit", "status": "done"},
        {"id": "judge", "name": "Judge", "status": "done" if verified_count else "needs_review"},
        {"id": "blue", "name": "Blue Patch", "status": "done" if patch_count else "skipped"},
        {"id": "retest", "name": "Retest", "status": "pending"},
    ]


def _stage_statuses_retest(retest_status):
    return [
        {"id": "parser", "name": "Rule Parser", "status": "done"},
        {"id": "red", "name": "Red Exploit", "status": "done"},
        {"id": "judge", "name": "Judge", "status": "done"},
        {"id": "blue", "name": "Blue Patch", "status": "done"},
        {
            "id": "retest",
            "name": "Retest",
            "status": "done" if retest_status == "passed" else "needs_review",
        },
    ]


def _normalize_extended_attack(report, workflow_input):
    scenario_id = workflow_input["scenario_id"]
    rule_version = workflow_input["rule_version"]
    business_params = workflow_input["request"]["business_params"]
    random_seed = workflow_input["request"]["random_seed"]
    error = report.get("error")
    error_code = error["code"] if isinstance(error, dict) else None
    parsed_rules = report.get("parsed_rules", [])
    missing_fields = report.get("missing_fields", [])
    attack_plans = report.get("attack_plans", [])
    plan_by_id = {p["plan_id"]: p for p in attack_plans}
    vulnerabilities = []
    for row in report.get("vulnerabilities", []):
        plan = plan_by_id.get(row["plan_id"], {})
        proof = {
            "source": report.get("source", "LOCAL_REAL_MCP"),
            "tool": "simulate_promo_exploit",
            "tool_version": "0.1.0",
            "input": plan.get("simulate_promo_exploit"),
            "output": row.get("evidence"),
        }
        vulnerabilities.append(
            {
                "plan_id": row["plan_id"],
                "rule_id": row["rule_id"],
                "title": f"{plan.get('strategy', 'promo')} 策略复现套利差额",
                "severity": "high",
                "status": "verified",
                "steps": plan.get("steps", []),
                "precondition": "；".join(plan.get("preconditions", [])),
                "proof": proof,
            }
        )
    candidates = [
        {
            "plan_id": p["plan_id"],
            "rule_id": p["rule_id"],
            "title": f"候选风险（{p.get('missing_evidence_code', 'UNVERIFIED')}）",
            "severity": "medium",
            "status": "candidate",
            "steps": p.get("steps", []),
            "precondition": "；".join(p.get("preconditions", [])),
            "missing_evidence_code": p.get("missing_evidence_code", "UNVERIFIED"),
            "proof": None,
        }
        for p in report.get("candidates", [])
    ]
    rounds = report.get("rounds", [])
    first_patches = deepcopy(rounds[0]["patches"]) if rounds else []
    exposure_before = report.get("exposure_before")
    max_loss_before = report.get("max_loss_before_cents")
    curve_before = (
        [point["max_loss_cents"] for point in exposure_before["hourly_series"]]
        if isinstance(exposure_before, dict) and exposure_before.get("hourly_series")
        else None
    )
    exposure_summary = (
        {
            "p50_loss_cents": exposure_before["p50_loss_cents"],
            "p95_loss_cents": exposure_before["p95_loss_cents"],
            "max_loss_cents": exposure_before["max_loss_cents"],
            "estimate_type": exposure_before["estimate_type"],
        }
        if isinstance(exposure_before, dict)
        else None
    )
    brs_before, brs_parts = _compute_brs_components(
        max_loss_before,
        business_params["budget_cap_cents"],
        len(vulnerabilities),
        len(attack_plans),
    )
    status = (
        "failed"
        if error_code in ("NO_PROMO_RULE", "INVALID_INPUT")
        else ("completed" if vulnerabilities else "needs_review")
    )
    effective_error = None if status == "completed" else error
    unknowns = [UNKNOWN_LABELS.get(code, code) for code in missing_fields] + [
        f"待核实：{c['rule_id']}（{c['missing_evidence_code']}）" for c in candidates
    ]
    tool_calls = [
        {"tool": name, "status": "ok"}
        for name in report.get("tool_trace", [])
        if name in ("simulate_promo_exploit", "estimate_financial_exposure")
    ]
    return {
        "scenario_id": scenario_id,
        "rule_version": rule_version,
        "source": report.get("source", "LOCAL_REAL_MCP"),
        "execution_mode": "local_mcp",
        "status": status,
        "error": effective_error,
        "random_seed": random_seed,
        "business_params": business_params,
        "simulation_params": (
            exposure_before.get("simulation_parameters")
            if isinstance(exposure_before, dict)
            else None
        ),
        "disclaimer": report.get("disclaimer", DISCLAIMER),
        "trace_ref": f"local:{scenario_id}",
        "parsed_rules": parsed_rules,
        "missing_fields": missing_fields,
        "assumptions": [
            "合成购物篮与参数化模拟，不构成真实损失预测。",
            "多策略状态由显式 synthetic_state 或缺口枚举驱动。",
        ],
        "unknowns": unknowns,
        "attack_plans": attack_plans,
        "candidates": candidates,
        "vulnerabilities": vulnerabilities,
        "blue_patches": first_patches,
        "investigation_suggestions": [
            {
                "plan_id": c["plan_id"],
                "rule_id": c["rule_id"],
                "missing_evidence_code": c["missing_evidence_code"],
            }
            for c in candidates
        ],
        "brs_score_before": brs_before,
        "brs_components_before": brs_parts,
        "brs_basis": "normalized_deterministic" if brs_before is not None else None,
        "max_loss_before_cents": max_loss_before,
        "hourly_loss_curve_before": curve_before,
        "exposure_summary_before": exposure_summary,
        "tool_calls": tool_calls,
        "knowledge": report.get("knowledge", {}),
        "stage_statuses": _stage_statuses_attack(
            status, error_code, len(parsed_rules), len(vulnerabilities), len(first_patches)
        ),
        "can_retest": bool(vulnerabilities and first_patches),
        "message": (
            "风险评估完成，已生成首轮最小补丁，等待确认后复测。"
            if status == "completed"
            else (
                "输入未包含有效促销条款或触发安全拦截。"
                if error_code == "NO_PROMO_RULE"
                else "存在证据缺口或未复现风险，已保留候选并转人工复核。"
            )
        ),
    }


def _normalize_standard_attack(report, workflow_input):
    data = _agentarts()["frontend"](report, "attack")
    if "detail" in data:
        raise OrchestratorError("INVALID_INPUT", data["detail"]["message"], 422)
    error = data.get("error")
    error_code = error["code"] if isinstance(error, dict) else None
    parsed_rules = data.get("parsed_rules", [])
    vulnerabilities = data.get("vulnerabilities", [])
    patches = data.get("blue_patches", [])
    exposure_before = report.get("exposure_before")
    exposure_summary = (
        {
            "p50_loss_cents": exposure_before["p50_loss_cents"],
            "p95_loss_cents": exposure_before["p95_loss_cents"],
            "max_loss_cents": exposure_before["max_loss_cents"],
            "estimate_type": exposure_before["estimate_type"],
        }
        if isinstance(exposure_before, dict)
        else None
    )
    raw_codes = {
        c["plan_id"]: c.get("missing_evidence_code")
        for c in report.get("candidates", [])
        if isinstance(c, dict) and "plan_id" in c
    }
    for cand in data.get("candidates", []):
        if isinstance(cand, dict) and cand.get("plan_id") in raw_codes:
            cand["missing_evidence_code"] = raw_codes[cand["plan_id"]]
    data["execution_mode"] = "local_mcp"
    data["missing_fields"] = report.get("missing_fields", [])
    data["exposure_summary_before"] = exposure_summary
    data["knowledge"] = {
        k: [c["id"] for c in report.get("knowledge", {}).get(k, [])]
        for k in ("B", "A", "C")
        if isinstance(report.get("knowledge"), dict) and k in report["knowledge"]
    }
    data["stage_statuses"] = _stage_statuses_attack(
        data["status"], error_code, len(parsed_rules), len(vulnerabilities), len(patches)
    )
    data["can_retest"] = bool(vulnerabilities and patches)
    return data


def _normalize_cloud_response(cloud_data, workflow_input):
    scenario_id = cloud_data.get("scenario_id") or workflow_input["scenario_id"]
    rule_version = cloud_data.get("rule_version") or workflow_input["rule_version"]
    status = cloud_data.get("status", "needs_review")
    error = cloud_data.get("error")
    error_code = error.get("code") if isinstance(error, dict) else None
    parser = cloud_data.get("parser") or {}
    parsed_rules = parser.get("parsed_rules") or cloud_data.get("parsed_rules") or []
    missing_fields = parser.get("missing_fields") or cloud_data.get("missing_fields") or []
    raw_vulns = cloud_data.get("vulnerabilities") or []
    vulnerabilities = []
    for row in raw_vulns:
        ev = row.get("evidence") or {}
        vulnerabilities.append(
            {
                "plan_id": row.get("plan_id", "cloud_plan"),
                "rule_id": row.get("rule_id", "R1"),
                "title": row.get("title", "AgentArts 云端已验证漏洞"),
                "severity": row.get("severity", "high"),
                "status": "verified",
                "steps": row.get("steps", ["由华为云 AgentArts 工作流调用确定性引擎复现"]),
                "precondition": row.get("precondition")
                or "；".join(cloud_data.get("preconditions") or []),
                "proof": {
                    "source": "AGENTARTS_CLOUD",
                    "tool": "simulate_promo_exploit",
                    "tool_version": cloud_data.get("engine", "agentarts-cloud"),
                    "input": ev.get("request"),
                    "output": ev.get("result") or ev,
                },
            }
        )
    raw_cands = cloud_data.get("candidates") or []
    candidates = [
        {
            "plan_id": c.get("plan_id", "candidate"),
            "rule_id": c.get("rule_id", "R1"),
            "title": c.get("title", "候选风险，尚无完整复现证据"),
            "severity": "medium",
            "status": "candidate",
            "steps": c.get("steps", []),
            "precondition": "；".join(c.get("preconditions") or []),
            "missing_evidence_code": c.get("missing_evidence_code", "UNVERIFIED"),
            "proof": None,
        }
        for c in raw_cands
    ]
    patches = cloud_data.get("blue_patches") or []
    brs_components = cloud_data.get("brs_components")
    if isinstance(brs_components, dict):
        brs_components = {
            ("impact" if k == "scope" else k): _nullable(v) for k, v in brs_components.items()
        }
    tool_calls = [
        {"tool": t, "status": "ok"} if isinstance(t, str) else t
        for t in (cloud_data.get("tool_trace") or [])
    ]
    render_suggestion = _agentarts()["render_suggestion"]
    suggestions = cloud_data.get("investigation_suggestions") or []
    unknowns = [UNKNOWN_LABELS.get(code, code) for code in missing_fields] + [
        render_suggestion(s)
        if isinstance(s, dict) and {"plan_id", "rule_id", "missing_evidence_code"} <= s.keys()
        else str(s)
        for s in suggestions
    ]
    attack_view = {
        "scenario_id": scenario_id,
        "rule_version": rule_version,
        "source": "AGENTARTS_CLOUD",
        "execution_mode": "agentarts_cloud",
        "status": "completed" if vulnerabilities else status,
        "error": None if vulnerabilities else error,
        "random_seed": cloud_data.get("random_seed", workflow_input["request"]["random_seed"]),
        "business_params": cloud_data.get(
            "business_params", workflow_input["request"]["business_params"]
        ),
        "simulation_params": (cloud_data.get("exposure_summary") or {}).get(
            "simulation_parameters"
        ),
        "disclaimer": cloud_data.get("disclaimer", DISCLAIMER),
        "trace_ref": f"agentarts:{scenario_id}",
        "parsed_rules": parsed_rules,
        "missing_fields": missing_fields,
        "assumptions": cloud_data.get("preconditions")
        or ["来自华为云 AgentArts 云端工作流实测返回。"],
        "unknowns": unknowns,
        "attack_plans": raw_cands + raw_vulns,
        "candidates": candidates,
        "vulnerabilities": vulnerabilities,
        "blue_patches": patches,
        "investigation_suggestions": suggestions,
        "brs_score_before": _nullable(cloud_data.get("brs_score_before")),
        "brs_components_before": brs_components,
        "brs_basis": "agentarts_cloud",
        "max_loss_before_cents": _nullable(cloud_data.get("max_loss_before_cents")),
        "hourly_loss_curve_before": None,
        "exposure_summary_before": cloud_data.get("exposure_summary"),
        "tool_calls": tool_calls,
        "knowledge": cloud_data.get("knowledge") or {},
        "role_checks": cloud_data.get("role_checks") or {},
        "stage_statuses": _stage_statuses_attack(
            status, error_code, len(parsed_rules), len(vulnerabilities), len(patches)
        ),
        "can_retest": bool(vulnerabilities and patches),
        "message": cloud_data.get("summary") or "AgentArts 云端工作流执行完成。",
    }
    return attack_view, cloud_data


def _validate_patches(patches):
    if not isinstance(patches, list) or not patches:
        raise OrchestratorError("INVALID_INPUT", "复测请求至少需要一条补丁", 422)
    for item in patches:
        if not isinstance(item, dict):
            raise OrchestratorError("INVALID_INPUT", "补丁项必须为对象", 422)
        target = item.get("target_rule_id")
        after_text = item.get("after_text")
        if not isinstance(target, str) or not target.strip():
            raise OrchestratorError("INVALID_INPUT", "补丁缺少有效 target_rule_id", 422)
        if not isinstance(after_text, str) or not after_text.strip():
            raise OrchestratorError("INVALID_INPUT", "补丁 after_text 不能为空", 422)
        if DESTRUCTIVE_PATCH.search(after_text):
            raise OrchestratorError(
                "INVALID_PATCH",
                "拒绝破坏性补丁：不允许粗暴取消全部优惠或禁止正常退货",
                422,
            )


def _enrich_patches(patches: list[dict], baseline: list[dict]) -> list[dict]:
    by_rule = {item.get("target_rule_id"): item for item in baseline if isinstance(item, dict)}
    enriched = []
    for patch in patches:
        base = by_rule.get(patch.get("target_rule_id"), {})
        merged = dict(base)
        merged.update(patch)
        enriched.append(merged)
    return enriched


class ChaosOrchestrator:
    def __init__(self):
        self._lock = threading.Lock()
        self._snapshots: dict[tuple[str, str, str], dict] = {}
        self._jobs: dict[str, dict] = {}
        self._executor = ThreadPoolExecutor(max_workers=4)

    def _build_workflow_input(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise OrchestratorError("INVALID_INPUT", "请求体必须为 JSON 对象", 422)
        scenario_type = payload.get("scenario_type", "ecommerce_promo")
        if scenario_type != "ecommerce_promo":
            raise OrchestratorError("INVALID_INPUT", "当前首期仅支持 ecommerce_promo 场景", 422)
        raw_rule_text = payload.get("raw_rule_text")
        if not isinstance(raw_rule_text, str) or len(raw_rule_text) > 8192:
            raise OrchestratorError(
                "INVALID_INPUT", "raw_rule_text 必须为长度不超过 8192 的字符串", 422
            )
        params = payload.get("business_params")
        if not isinstance(params, dict):
            raise OrchestratorError("INVALID_INPUT", "缺少 business_params 对象", 422)
        defaults = _agentarts()["main_input"]()["request"]["business_params"]
        required_keys = (
            "average_order_value_cents",
            "cost_ratio_bps",
            "expected_orders",
            "budget_cap_cents",
        )
        business_params = {}
        for key in required_keys:
            value = params.get(key, defaults[key] if key == "budget_cap_cents" else None)
            if type(value) is not int:
                raise OrchestratorError("INVALID_INPUT", f"{key} 必须为整数", 422)
            business_params[key] = value
        if not 1 <= business_params["average_order_value_cents"] <= 10**12 - 10_000:
            raise OrchestratorError("INVALID_INPUT", "average_order_value_cents 超出允许范围", 422)
        if not 0 <= business_params["cost_ratio_bps"] <= 10000:
            raise OrchestratorError("INVALID_INPUT", "cost_ratio_bps 必须在 0 到 10000 之间", 422)
        if not 1 <= business_params["expected_orders"] <= 1_000_000:
            raise OrchestratorError(
                "INVALID_INPUT", "expected_orders 必须在 1 到 1000000 之间", 422
            )
        if not 0 <= business_params["budget_cap_cents"] <= 10**15:
            raise OrchestratorError("INVALID_INPUT", "budget_cap_cents 超出允许范围", 422)
        random_seed = payload.get("random_seed", 20261212)
        if type(random_seed) is not int or not 0 <= random_seed <= 2**63 - 1:
            raise OrchestratorError("INVALID_INPUT", "random_seed 必须为非负 64 位整数", 422)
        scenario_id = payload.get("scenario_id") or f"bp-{uuid.uuid4().hex[:10]}"
        if not isinstance(scenario_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,64}", scenario_id
        ):
            raise OrchestratorError("INVALID_INPUT", "scenario_id 格式不合法", 422)
        workflow_input = {
            "scenario_id": scenario_id,
            "rule_version": "v1",
            "request": {
                "scenario_type": scenario_type,
                "raw_rule_text": raw_rule_text,
                "business_params": business_params,
                "random_seed": random_seed,
            },
        }
        if payload.get("synthetic_state") is not None:
            if not isinstance(payload["synthetic_state"], dict):
                raise OrchestratorError("INVALID_INPUT", "synthetic_state 必须为对象", 422)
            workflow_input["synthetic_state"] = deepcopy(payload["synthetic_state"])
        return workflow_input

    def run_attack(
        self, payload: dict, *, caller_scope: str = "default", cloud_client=None
    ) -> dict:
        execution_mode = payload.get("execution_mode", "local_mcp")
        if execution_mode not in ("local_mcp", "agentarts_cloud"):
            raise OrchestratorError(
                "INVALID_INPUT",
                "execution_mode 仅支持 local_mcp 或 agentarts_cloud",
                422,
            )
        workflow_input = self._build_workflow_input(payload)
        scenario_id = workflow_input["scenario_id"]
        rule_version = workflow_input["rule_version"]

        if execution_mode == "agentarts_cloud":
            cloud_query = {
                "scenario_id": scenario_id,
                "rule_version": rule_version,
                "request": workflow_input["request"],
            }
            try:
                cloud_raw = invoke_workflow(cloud_query, client=cloud_client)
            except AgentArtsClientError as exc:
                return {
                    "scenario_id": scenario_id,
                    "rule_version": rule_version,
                    "source": "AGENTARTS_CLOUD",
                    "execution_mode": "agentarts_cloud",
                    "status": "failed",
                    "error": {"code": exc.code, "message": exc.message},
                    "random_seed": workflow_input["request"]["random_seed"],
                    "business_params": workflow_input["request"]["business_params"],
                    "simulation_params": None,
                    "disclaimer": DISCLAIMER,
                    "trace_ref": f"agentarts:{scenario_id}",
                    "parsed_rules": [],
                    "missing_fields": [],
                    "assumptions": [],
                    "unknowns": [],
                    "attack_plans": [],
                    "candidates": [],
                    "vulnerabilities": [],
                    "blue_patches": [],
                    "investigation_suggestions": [],
                    "brs_score_before": None,
                    "brs_components_before": None,
                    "brs_basis": None,
                    "max_loss_before_cents": None,
                    "hourly_loss_curve_before": None,
                    "exposure_summary_before": None,
                    "tool_calls": [],
                    "knowledge": {},
                    "stage_statuses": _stage_statuses_attack("failed", exc.code, 0, 0, 0),
                    "can_retest": False,
                    "message": exc.message,
                }
            attack_view, cloud_snapshot = _normalize_cloud_response(cloud_raw, workflow_input)
            with self._lock:
                self._snapshots[(caller_scope, scenario_id, rule_version)] = {
                    "kind": "cloud",
                    "workflow_input": deepcopy(workflow_input),
                    "attack": deepcopy(attack_view),
                    "cloud_raw": deepcopy(cloud_snapshot),
                    "retry_count": 0,
                    "replays": {},
                }
            return attack_view

        aa = _agentarts()
        extended = aa["is_extended_payload"](workflow_input)
        if extended:
            report = aa["run_extended_audit"](deepcopy(workflow_input))
            attack_view = _normalize_extended_attack(report, workflow_input)
        else:
            report = aa["run"](deepcopy(workflow_input))
            attack_view = _normalize_standard_attack(report, workflow_input)

        with self._lock:
            self._snapshots[(caller_scope, scenario_id, rule_version)] = {
                "kind": "extended" if extended else "standard",
                "workflow_input": deepcopy(workflow_input),
                "report": deepcopy(report),
                "attack": deepcopy(attack_view),
                "retry_count": 0,
                "replays": {},
            }
        return attack_view

    def _retest_standard(self, snap: dict, round_index: int, patches: list[dict]) -> dict:
        report = snap["report"]
        attack = snap["attack"]
        rounds = report.get("rounds") or []
        if not rounds:
            raise OrchestratorError("RETEST_NOT_READY", "当前场景不存在已证实的可复测漏洞", 422)
        idx = min(round_index, len(rounds) - 1)
        chosen = rounds[idx]
        verification = chosen["verification"]
        simulation = chosen["simulation"]
        exposure = chosen["exposure"]
        max_before = attack["max_loss_before_cents"]
        max_after = exposure["max_loss_cents"]
        curve_after = [point["max_loss_cents"] for point in exposure["hourly_series"]]
        passed = (
            verification["patch_effective"]
            and verification["retest_passed"]
            and verification["ux_preservation_score"] >= verification["ux_threshold"]
            and not verification["remaining_attack_paths"]
            and simulation["merchant_loss_cents"] == 0
            and simulation["exploit_gain_cents"] == 0
        )
        low_ux = verification["ux_preservation_score"] < verification["ux_threshold"]
        next_retry = 0 if (passed or low_ux) else min(2, round_index + 1)
        can_retry = not passed and not low_ux and next_retry < 2 and len(rounds) > round_index + 1
        version = chosen.get("patch_version") or chosen.get("version") or f"v{idx + 2}"
        error = None
        if not passed:
            code = (
                "UX_REGRESSION_FAILED"
                if low_ux
                else ("MAX_RETRY_EXCEEDED" if next_retry >= 2 else "RESIDUAL_RISK")
            )
            error = {
                "code": code,
                "message": (
                    "正常用户权益保留率未达阈值 0.80，已立即停止复测。"
                    if low_ux
                    else (
                        "已达最大复测轮次（2 轮）仍有残留亏损，转人工复核。"
                        if next_retry >= 2
                        else "首轮补丁仍有残留风险，可进入第 2 轮增强修补。"
                    )
                ),
            }
        plan = report["attack_plans"][0]
        proof = {
            "source": report["source"],
            "tool": "simulate_promo_exploit",
            "tool_version": "0.1.0",
            "input": chosen["verification"] and plan["simulate_promo_exploit"],
            "output": simulation,
        }
        remaining = []
        if not passed:
            remaining.append(
                {
                    "plan_id": plan["plan_id"],
                    "rule_id": plan["rule_id"],
                    "title": "重算优惠后仍有单笔商家亏损",
                    "severity": "high",
                    "status": "verified",
                    "steps": plan["steps"],
                    "precondition": "；".join(plan["preconditions"]),
                    "proof": proof,
                }
            )
        reduction = _agentarts()["reduction"]
        bps = reduction(max_before, max_after) if max_before is not None else NA
        rate = None if not max_before else round((max_before - max_after) / max_before, 6)
        brs_after, brs_parts_after = _compute_brs_components(
            max_after,
            snap["workflow_input"]["request"]["business_params"]["budget_cap_cents"],
            len(remaining),
            len(report["attack_plans"]),
        )
        next_patches = (
            deepcopy(rounds[round_index + 1]["blue"]["blue_patches"])
            if can_retry
            else _enrich_patches(patches, attack.get("blue_patches") or [])
        )
        retest_status = "passed" if passed else "failed"
        summary = (
            f"复测通过：商家单笔亏损降至 {simulation['merchant_loss_cents']} 分，"
            f"正常用户保留 {verification['normal_user_scenarios_preserved']}/"
            f"{verification['normal_user_scenarios_total']}。"
            if passed
            else (error["message"] if error else "复测未通过，需人工复核。")
        )
        return {
            "scenario_id": attack["scenario_id"],
            "original_rule_version": attack["rule_version"],
            "rule_version": version,
            "source": attack["source"],
            "execution_mode": attack["execution_mode"],
            "status": "completed" if passed else "needs_review",
            "retest_status": retest_status,
            "error": error,
            "random_seed": attack["random_seed"],
            "business_params": attack["business_params"],
            "simulation_params": exposure["simulation_parameters"],
            "disclaimer": attack["disclaimer"],
            "trace_ref": attack["trace_ref"],
            "retry_count": next_retry,
            "max_rounds": 2,
            "can_retry": can_retry,
            "patch_effective": verification["patch_effective"],
            "post_patch_loss_cents": verification["post_patch_loss_cents"],
            "normal_user_scenarios_total": verification["normal_user_scenarios_total"],
            "normal_user_scenarios_preserved": verification["normal_user_scenarios_preserved"],
            "ux_preservation_score": verification["ux_preservation_score"],
            "ux_threshold": verification["ux_threshold"],
            "brs_score_before": attack["brs_score_before"],
            "brs_score_after": brs_after,
            "brs_components_after": brs_parts_after,
            "max_loss_before_cents": max_before,
            "max_loss_after_cents": max_after,
            "hourly_loss_curve_before": attack["hourly_loss_curve_before"],
            "hourly_loss_curve_after": curve_after,
            "exposure_reduction_rate": rate,
            "exposure_reduction_bps": _serialize_bps(bps),
            "remaining_vulnerabilities": remaining,
            "blue_patches": next_patches,
            "verification": verification,
            "proof": proof,
            "retest_summary": summary,
            "tool_calls": [
                {"tool": "verify_rule_patch", "status": "ok"},
                {"tool": "simulate_promo_exploit", "status": "ok"},
                {"tool": "estimate_financial_exposure", "status": "ok"},
                {"tool": "calculate_risk_metrics", "status": "ok"},
            ],
            "stage_statuses": _stage_statuses_retest(retest_status),
        }

    def _retest_extended(self, snap: dict, round_index: int, patches: list[dict]) -> dict:
        report = snap["report"]
        attack = snap["attack"]
        rounds = report.get("rounds") or []
        if not rounds:
            raise OrchestratorError("RETEST_NOT_READY", "当前场景不存在已证实的可复测漏洞", 422)
        idx = min(round_index, len(rounds) - 1)
        chosen = rounds[idx]
        remaining_ids = chosen["remaining"]
        weakest = min(
            chosen["results"], key=lambda item: item["verification"]["ux_preservation_score"]
        )
        worst = max(chosen["results"], key=lambda item: item["result"]["exploit_gain_cents"])
        ux = weakest["verification"]["ux_preservation_score"]
        threshold = weakest["verification"]["ux_threshold"]
        passed = not remaining_ids and ux >= threshold and not report.get("gaps")
        low_ux = ux < threshold
        next_retry = 0 if (passed or low_ux) else min(2, round_index + 1)
        can_retry = not passed and not low_ux and next_retry < 2 and len(rounds) > round_index + 1
        max_before = attack["max_loss_before_cents"] or 0
        if idx == len(rounds) - 1 and report.get("exposure_after"):
            exposure_after = report["exposure_after"]
        else:
            from breakpoint_mcp.risk import estimate_financial_exposure

            b = snap["workflow_input"]["request"]["business_params"]
            exposure_after = estimate_financial_exposure(
                {
                    "loss_per_order_cents": worst["result"]["exploit_gain_cents"],
                    "expected_orders": b["expected_orders"],
                    "exploit_difficulty": 3,
                    "has_budget_cap": True,
                    "budget_cap_cents": b["budget_cap_cents"],
                    "time_horizon_hours": 24,
                    "simulation_runs": 5000,
                    "random_seed": attack["random_seed"],
                }
            )
        max_after = exposure_after["max_loss_cents"]
        curve_after = [point["max_loss_cents"] for point in exposure_after["hourly_series"]]
        reduction = _agentarts()["reduction"]
        bps = reduction(max_before, max_after) if max_before else NA
        rate = None if not max_before else round((max_before - max_after) / max_before, 6)
        plan_by_id = {p["plan_id"]: p for p in report.get("attack_plans", [])}
        remaining = [
            {
                "plan_id": item["plan_id"],
                "rule_id": plan_by_id.get(item["plan_id"], {}).get("rule_id", "R1"),
                "title": "本轮补丁后仍有残余套利路径",
                "severity": "high",
                "status": "verified",
                "steps": plan_by_id.get(item["plan_id"], {}).get("steps", []),
                "precondition": "；".join(
                    plan_by_id.get(item["plan_id"], {}).get("preconditions", [])
                ),
                "proof": {
                    "source": attack["source"],
                    "tool": "simulate_promo_exploit",
                    "tool_version": "0.1.0",
                    "input": item["after"],
                    "output": item["result"],
                },
            }
            for item in chosen["results"]
            if item["plan_id"] in remaining_ids
        ]
        error = None
        if not passed:
            code = (
                "UX_REGRESSION_FAILED"
                if low_ux
                else ("MAX_RETRY_EXCEEDED" if next_retry >= 2 else "RESIDUAL_RISK")
            )
            error = {
                "code": code,
                "message": (
                    "正常用户权益保留率未达阈值 0.80，已停止复测。"
                    if low_ux
                    else (
                        "已达最大复测轮次（2 轮）仍有残余风险，转人工复核。"
                        if next_retry >= 2
                        else "首轮单次重算仍有残余套利，已生成第 2 轮累计扣回增强补丁，请继续复测。"
                    )
                ),
            }
        brs_after, brs_parts_after = _compute_brs_components(
            max_after,
            snap["workflow_input"]["request"]["business_params"]["budget_cap_cents"],
            len(remaining),
            len(report["attack_plans"]),
        )
        next_patches = (
            deepcopy(rounds[round_index + 1]["patches"])
            if can_retry
            else _enrich_patches(patches, attack.get("blue_patches") or [])
        )
        retest_status = "passed" if passed else "failed"
        verification = dict(
            weakest["verification"],
            patch_effective=not remaining_ids,
            remaining_attack_paths=remaining_ids,
            retest_passed=passed,
            post_patch_loss_cents=max(
                item["result"]["merchant_loss_cents"] for item in chosen["results"]
            ),
        )
        return {
            "scenario_id": attack["scenario_id"],
            "original_rule_version": attack["rule_version"],
            "rule_version": chosen["version"],
            "source": attack["source"],
            "execution_mode": attack["execution_mode"],
            "status": "completed" if passed else "needs_review",
            "retest_status": retest_status,
            "error": error,
            "random_seed": attack["random_seed"],
            "business_params": attack["business_params"],
            "simulation_params": exposure_after["simulation_parameters"],
            "disclaimer": attack["disclaimer"],
            "trace_ref": attack["trace_ref"],
            "retry_count": next_retry,
            "max_rounds": 2,
            "can_retry": can_retry,
            "patch_effective": verification["patch_effective"],
            "post_patch_loss_cents": verification["post_patch_loss_cents"],
            "normal_user_scenarios_total": verification["normal_user_scenarios_total"],
            "normal_user_scenarios_preserved": verification["normal_user_scenarios_preserved"],
            "ux_preservation_score": ux,
            "ux_threshold": threshold,
            "brs_score_before": attack["brs_score_before"],
            "brs_score_after": brs_after,
            "brs_components_after": brs_parts_after,
            "max_loss_before_cents": max_before,
            "max_loss_after_cents": max_after,
            "hourly_loss_curve_before": attack["hourly_loss_curve_before"],
            "hourly_loss_curve_after": curve_after,
            "exposure_reduction_rate": rate,
            "exposure_reduction_bps": _serialize_bps(bps),
            "remaining_vulnerabilities": remaining,
            "blue_patches": next_patches,
            "verification": verification,
            "proof": {
                "source": attack["source"],
                "tool": "simulate_promo_exploit",
                "tool_version": "0.1.0",
                "input": worst["after"],
                "output": worst["result"],
            },
            "retest_summary": (
                f"第 {idx + 1} 轮复测通过，套利差额降至 0 分，正常用户保留 "
                f"{verification['normal_user_scenarios_preserved']}/"
                f"{verification['normal_user_scenarios_total']}。"
                if passed
                else (error["message"] if error else "复测未通过，需人工复核。")
            ),
            "tool_calls": [
                {"tool": "verify_rule_patch", "status": "ok"},
                {"tool": "simulate_promo_exploit", "status": "ok"},
                {"tool": "estimate_financial_exposure", "status": "ok"},
                {"tool": "calculate_risk_metrics", "status": "ok"},
            ],
            "stage_statuses": _stage_statuses_retest(retest_status),
        }

    def _retest_cloud(self, snap: dict, patches: list[dict]) -> dict:
        cloud = snap["cloud_raw"]
        attack = snap["attack"]
        verification = cloud.get("verification")
        if not isinstance(verification, dict):
            raise OrchestratorError("RETEST_NOT_READY", "云端结果未包含可复测验证数据", 422)
        retest_status = cloud.get("retest_status", "needs_review")
        max_before = attack["max_loss_before_cents"]
        max_after = _nullable(cloud.get("max_loss_after_cents"))
        reduction = _agentarts()["reduction"]
        bps = (
            reduction(max_before, max_after)
            if max_before is not None and max_after is not None
            else NA
        )
        return {
            "scenario_id": attack["scenario_id"],
            "original_rule_version": attack["rule_version"],
            "rule_version": cloud.get("patch_version") or "v2",
            "source": "AGENTARTS_CLOUD",
            "execution_mode": "agentarts_cloud",
            "status": cloud.get("status", "needs_review"),
            "retest_status": retest_status,
            "error": cloud.get("error"),
            "random_seed": attack["random_seed"],
            "business_params": attack["business_params"],
            "simulation_params": attack["simulation_params"],
            "disclaimer": attack["disclaimer"],
            "trace_ref": attack["trace_ref"],
            "retry_count": cloud.get("retry_count", 0),
            "max_rounds": 2,
            "can_retry": False,
            "patch_effective": verification.get("patch_effective"),
            "post_patch_loss_cents": verification.get("post_patch_loss_cents"),
            "normal_user_scenarios_total": verification.get("normal_user_scenarios_total"),
            "normal_user_scenarios_preserved": verification.get("normal_user_scenarios_preserved"),
            "ux_preservation_score": verification.get("ux_preservation_score"),
            "ux_threshold": verification.get("ux_threshold", 0.8),
            "brs_score_before": attack["brs_score_before"],
            "brs_score_after": _nullable(cloud.get("brs_score_after")),
            "brs_components_after": None,
            "max_loss_before_cents": max_before,
            "max_loss_after_cents": max_after,
            "hourly_loss_curve_before": None,
            "hourly_loss_curve_after": None,
            "exposure_reduction_rate": _nullable(cloud.get("exposure_reduction_rate")),
            "exposure_reduction_bps": _serialize_bps(bps),
            "remaining_vulnerabilities": [],
            "blue_patches": cloud.get("blue_patches") or patches,
            "verification": verification,
            "proof": {
                "source": "AGENTARTS_CLOUD",
                "tool": "verify_rule_patch",
                "tool_version": cloud.get("engine", "agentarts-cloud"),
                "input": None,
                "output": cloud.get("simulation_after"),
            },
            "retest_summary": cloud.get("summary") or "来自 AgentArts 云端实测复测结论。",
            "tool_calls": attack["tool_calls"],
            "stage_statuses": _stage_statuses_retest(retest_status),
        }

    def run_retest(self, payload: dict, *, caller_scope: str = "default") -> dict:
        if not isinstance(payload, dict):
            raise OrchestratorError("INVALID_INPUT", "请求体必须为 JSON 对象", 422)
        scenario_id = payload.get("scenario_id")
        original_version = payload.get("original_rule_version", "v1")
        patches = payload.get("patches")
        random_seed = payload.get("random_seed")
        _validate_patches(patches)
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise OrchestratorError("INVALID_INPUT", "缺少 scenario_id", 422)
        if type(random_seed) is not int:
            raise OrchestratorError("INVALID_INPUT", "random_seed 必须为整数", 422)
        key = (caller_scope, scenario_id, original_version)
        replay_key = (
            payload.get("idempotency_key")
            or hashlib.sha256(
                json.dumps(
                    {"patches": patches, "seed": random_seed},
                    sort_keys=True,
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
        )

        with self._lock:
            snap = self._snapshots.get(key)
            if snap is None:
                raise OrchestratorError(
                    "SCENARIO_NOT_FOUND",
                    f"未找到场景 {scenario_id} ({original_version}) 的攻击快照，请先启动攻防",
                    404,
                )
            if snap["workflow_input"]["request"]["random_seed"] != random_seed:
                raise OrchestratorError(
                    "SEED_MISMATCH",
                    "复测 random_seed 必须与攻击快照保持一致",
                    422,
                )
            if replay_key in snap["replays"]:
                return deepcopy(snap["replays"][replay_key])
            if snap["retry_count"] >= 2:
                raise OrchestratorError(
                    "MAX_RETRY_EXCEEDED",
                    "该场景已达到最大 2 轮复测上限，不可继续重试",
                    409,
                )
            round_index = snap["retry_count"]
            snap_copy = deepcopy(snap)

        if snap_copy["kind"] == "cloud":
            result = self._retest_cloud(snap_copy, patches)
        elif snap_copy["kind"] == "extended":
            result = self._retest_extended(snap_copy, round_index, patches)
        else:
            result = self._retest_standard(snap_copy, round_index, patches)

        with self._lock:
            live = self._snapshots[key]
            live["retry_count"] = max(live["retry_count"], round_index + 1)
            if result["status"] == "completed" or not result["can_retry"]:
                live["retry_count"] = max(
                    live["retry_count"], 2 if result["retry_count"] >= 2 else 1
                )
            live["replays"][replay_key] = deepcopy(result)
        return result

    def submit_job(self, action: str, payload: dict, *, caller_scope: str = "default") -> dict:
        job_id = f"job-{uuid.uuid4().hex[:12]}"
        record = {
            "job_id": job_id,
            "action": action,
            "caller_scope": caller_scope,
            "job_status": "queued",
            "stage": "queued",
            "result": None,
            "error": None,
        }
        with self._lock:
            self._jobs[job_id] = record

        def worker():
            with self._lock:
                self._jobs[job_id]["job_status"] = "running"
                self._jobs[job_id]["stage"] = action
            try:
                output = (
                    self.run_attack(payload, caller_scope=caller_scope)
                    if action == "attack"
                    else self.run_retest(payload, caller_scope=caller_scope)
                )
                with self._lock:
                    self._jobs[job_id]["job_status"] = "completed"
                    self._jobs[job_id]["stage"] = "done"
                    self._jobs[job_id]["result"] = output
            except OrchestratorError as exc:
                with self._lock:
                    self._jobs[job_id]["job_status"] = "failed"
                    self._jobs[job_id]["stage"] = "failed"
                    self._jobs[job_id]["error"] = {
                        "code": exc.code,
                        "message": exc.message,
                        "status_code": exc.status_code,
                    }

        self._executor.submit(worker)
        return {"job_id": job_id, "action": action, "job_status": "queued"}

    def get_job(self, job_id: str, *, caller_scope: str = "default") -> dict:
        with self._lock:
            record = self._jobs.get(job_id)
            if record is None or record["caller_scope"] != caller_scope:
                raise OrchestratorError("JOB_NOT_FOUND", f"未找到任务 {job_id}", 404)
            return {k: deepcopy(v) for k, v in record.items() if k != "caller_scope"}

    def invoke_runtime(self, body: dict, *, caller_scope: str = "runtime") -> dict:
        if not isinstance(body, dict):
            raise OrchestratorError("INVALID_INPUT", "invocations 请求体必须为 JSON 对象", 422)
        if body.get("action") == "retest" and isinstance(body.get("payload"), dict):
            return self.run_retest(body["payload"], caller_scope=caller_scope)
        if body.get("action") == "attack" and isinstance(body.get("payload"), dict):
            return self.run_attack(body["payload"], caller_scope=caller_scope)
        query = body.get("query")
        if query is None and isinstance(body.get("inputs"), dict):
            query = body["inputs"].get("query")
        if isinstance(query, dict):
            if "request" in query and isinstance(query["request"], dict):
                merged = dict(query["request"])
                if "scenario_id" in query:
                    merged["scenario_id"] = query["scenario_id"]
                if "synthetic_state" in query:
                    merged["synthetic_state"] = query["synthetic_state"]
                return self.run_attack(merged, caller_scope=caller_scope)
            return self.run_attack(query, caller_scope=caller_scope)
        if isinstance(query, str) and query.strip():
            stripped = query.strip()
            if stripped.startswith("{"):
                parsed = json.loads(stripped)
                return self.invoke_runtime({"query": parsed}, caller_scope=caller_scope)
            defaults = _agentarts()["main_input"]()["request"]
            attack_res = self.run_attack(
                {
                    "scenario_type": "ecommerce_promo",
                    "raw_rule_text": stripped,
                    "business_params": defaults["business_params"],
                    "random_seed": defaults["random_seed"],
                },
                caller_scope=caller_scope,
            )
            if attack_res.get("can_retest"):
                retest_res = self.run_retest(
                    {
                        "scenario_id": attack_res["scenario_id"],
                        "original_rule_version": attack_res["rule_version"],
                        "patches": attack_res["blue_patches"],
                        "random_seed": attack_res["random_seed"],
                    },
                    caller_scope=caller_scope,
                )
                return {
                    **attack_res,
                    "retest": retest_res,
                    "retest_status": retest_res["retest_status"],
                }
            return attack_res
        raise OrchestratorError("INVALID_INPUT", "缺少 query、inputs.query 或 action/payload", 422)
