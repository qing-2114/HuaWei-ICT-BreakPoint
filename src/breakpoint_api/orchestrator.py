import hashlib
import json
import re
import sys
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

from breakpoint_api import mcp_verifier
from breakpoint_api.agentarts_client import AgentArtsClientError, invoke_workflow
from breakpoint_api.evidence import (
    EvidenceConflict,
    confirm_attack,
    confirm_cloud,
    confirm_ready,
    evaluate_round,
    require,
    scenario_plans,
    suggestion,
    valid_curve,
    worst_result,
)
from breakpoint_api.reporting import (
    BRS_BASIS,
    BRS_VERSION,
    compute_brs_components,
    finding_title,
    refund_audit,
)
from breakpoint_mcp.promo import simulate_promo_exploit
from breakpoint_mcp.risk import estimate_financial_exposure

_FILE_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = str(_FILE_ROOT if (_FILE_ROOT / "agentarts").is_dir() else Path.cwd())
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


def _digest(values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def _simulation_proof(row, source):
    return {
        "source": source,
        "tool": "simulate_promo_exploit",
        "tool_version": "0.1.0",
        "input": row["after"],
        "output": row["simulation"],
    }


def _annotate_evidence(vuln: dict) -> dict:
    proof = vuln.get("proof")
    gaps = []
    if not vuln.get("plan_id"):
        gaps.append("缺少计划标识")
    if not vuln.get("rule_id"):
        gaps.append("缺少规则编号")
    steps = vuln.get("steps")
    if (
        not isinstance(steps, list)
        or not steps
        or not all(isinstance(s, str) and s.strip() for s in steps)
    ):
        gaps.append("缺少复现步骤")
    if not isinstance(proof, dict) or not proof.get("tool"):
        gaps.append("缺少工具声明")
    if (
        not isinstance(proof, dict)
        or not isinstance(proof.get("input"), dict)
        or not proof.get("input")
    ):
        gaps.append("缺少复算输入")
    if (
        not isinstance(proof, dict)
        or not isinstance(proof.get("output"), dict)
        or not proof.get("output")
    ):
        gaps.append("缺少证据输出")
    vuln["evidence_complete"] = not gaps
    vuln["evidence_gaps"] = gaps
    return vuln


def _bind_patches_to_plans(submitted: list[dict], baseline: list[dict]) -> dict[str, dict]:
    by_plan = {
        p["plan_id"]: p
        for p in baseline
        if isinstance(p, dict) and isinstance(p.get("plan_id"), str)
    }
    by_rule: dict[str, list[dict]] = {}
    for p in baseline:
        if isinstance(p, dict) and isinstance(p.get("target_rule_id"), str):
            by_rule.setdefault(p["target_rule_id"], []).append(p)
    bound: dict[str, dict] = {}
    unscoped_by_rule: dict[str, list[dict]] = {}
    for patch in submitted:
        pid = patch.get("plan_id")
        rule_id = patch["target_rule_id"]
        if pid is not None:
            if pid not in by_plan:
                raise OrchestratorError("INVALID_PATCH", f"补丁引用了未知漏洞计划 {pid}", 422)
            expected_rule = by_plan[pid].get("target_rule_id")
            if expected_rule and rule_id != expected_rule:
                raise OrchestratorError(
                    "PATCH_CONFLICT",
                    f"计划 {pid} 的目标规则应为 {expected_rule}，收到 {rule_id}",
                    422,
                )
            if pid in bound and bound[pid]["after_text"].strip() != patch["after_text"].strip():
                raise OrchestratorError("PATCH_CONFLICT", f"同一漏洞计划 {pid} 存在冲突补丁", 422)
            merged = dict(by_plan[pid])
            merged.update(patch)
            bound[pid] = merged
        else:
            unscoped_by_rule.setdefault(rule_id, []).append(patch)
    for rule_id, items in unscoped_by_rule.items():
        targets = by_rule.get(rule_id) or []
        unique_texts = {item["after_text"].strip() for item in items}
        if len(unique_texts) > 1:
            raise OrchestratorError(
                "PATCH_CONFLICT",
                f"同一规则 {rule_id} 存在多条内容冲突的补丁，请通过 plan_id 明确绑定目标计划",
                422,
            )
        if len(targets) != 1:
            raise OrchestratorError("PATCH_CONFLICT", "请指定唯一的目标计划")
        chosen = items[0]
        for base in targets:
            pid = base["plan_id"]
            if pid in bound and bound[pid]["after_text"].strip() != chosen["after_text"].strip():
                raise OrchestratorError("PATCH_CONFLICT", f"计划 {pid} 存在冲突补丁", 422)
            if pid not in bound:
                merged = dict(base)
                merged.update(chosen)
                merged["plan_id"] = pid
                bound[pid] = merged
    return bound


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
            _annotate_evidence(
                {
                    "plan_id": row["plan_id"],
                    "rule_id": row["rule_id"],
                    "title": finding_title(
                        row["evidence"], f"{plan.get('strategy', 'promo')} 规则违规"
                    ),
                    "severity": "high",
                    "status": row.get("status"),
                    "steps": plan.get("steps", []),
                    "precondition": "；".join(plan.get("preconditions", [])),
                    "proof": proof,
                }
            )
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
    brs_before, brs_parts = compute_brs_components(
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
    vulnerabilities = [_annotate_evidence(v) for v in data.get("vulnerabilities", [])]
    data["vulnerabilities"] = vulnerabilities
    patches = data.get("blue_patches", [])
    if vulnerabilities and patches:
        default_plan_id = vulnerabilities[0].get("plan_id")
        for patch in patches:
            if isinstance(patch, dict) and not patch.get("plan_id") and default_plan_id:
                patch["plan_id"] = default_plan_id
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
        has_structured = isinstance(ev, dict) and ("request" in ev or "result" in ev)
        raw_steps = row.get("steps")
        steps = raw_steps if isinstance(raw_steps, list) else []
        raw_pre = row.get("preconditions")
        precondition = (
            row.get("precondition")
            or ("；".join(raw_pre) if isinstance(raw_pre, list) else "")
            or "；".join(cloud_data.get("preconditions") or [])
        )
        vulnerabilities.append(
            _annotate_evidence(
                {
                    "plan_id": row.get("plan_id"),
                    "rule_id": row.get("rule_id"),
                    "rule_ids": row.get("rule_ids")
                    or ([row["rule_id"]] if row.get("rule_id") else []),
                    "title": row.get("title")
                    or (
                        f"{row.get('strategy', 'cloud')} 策略云端已验证漏洞"
                        if row.get("strategy")
                        else "AgentArts 云端已验证漏洞"
                    ),
                    "severity": row.get("severity", "high"),
                    "status": row.get("status"),
                    "steps": steps,
                    "precondition": precondition,
                    "proof": {
                        "source": ev.get("source") or "AGENTARTS_CLOUD",
                        "tool": ev.get("tool"),
                        "tool_version": ev.get("tool_version"),
                        "input": ev.get("request") if isinstance(ev, dict) else None,
                        "output": ev.get("result") if has_structured else (ev or None),
                    },
                }
            )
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
    curve_before = cloud_data.get("hourly_loss_curve_before")
    max_loss_before = _nullable(cloud_data.get("max_loss_before_cents"))
    if not valid_curve(curve_before, max_loss_before):
        curve_before = None
    attack_view = {
        "scenario_id": scenario_id,
        "rule_version": rule_version,
        "source": "AGENTARTS_CLOUD",
        "execution_mode": "agentarts_cloud",
        "status": "completed" if vulnerabilities and patches else status,
        "error": None if vulnerabilities and patches else error,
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
        "max_loss_before_cents": max_loss_before,
        "hourly_loss_curve_before": curve_before,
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
        if (
            "plan_id" in item
            and item["plan_id"] is not None
            and (not isinstance(item["plan_id"], str) or not item["plan_id"].strip())
        ):
            raise OrchestratorError("INVALID_INPUT", "补丁 plan_id 必须为非空字符串", 422)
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


class ChaosOrchestrator:
    MAX_SNAPSHOTS = 128
    MAX_JOBS = 256
    MAX_ACTIVE_JOBS = 4
    RETENTION_SECONDS = 1800

    def __init__(self):
        self._lock = threading.RLock()
        self._snapshots: dict[tuple[str, str, str], dict] = {}
        self._generations = {}
        self._requests = {}
        self._jobs: dict[str, dict] = {}
        self._executor = ThreadPoolExecutor(max_workers=self.MAX_ACTIVE_JOBS)

    def _trim_jobs(self, reserve=0):
        now = time.monotonic()
        completed = sorted(
            (item["finished_at"], job_id)
            for job_id, item in self._jobs.items()
            if "finished_at" in item
        )
        for stamp, job_id in completed:
            if now - stamp < self.RETENTION_SECONDS and len(self._jobs) + reserve <= self.MAX_JOBS:
                break
            del self._jobs[job_id]

    def _drop_snapshot(self, key):
        old = self._snapshots.pop(key, None)
        if old:
            snapshot = old["attack"]["attack_snapshot_id"]
            for token, record in list(self._requests.items()):
                if record["snapshot"] == snapshot and record["future"].done():
                    del self._requests[token]
        self._generations.pop(key, None)

    def _trim_snapshots(self, reserve=0):
        now = time.monotonic()
        idle = sorted(
            (item["updated_at"], key)
            for key, item in self._snapshots.items()
            if item["pending"] is None
        )
        for stamp, key in idle:
            if (
                now - stamp < self.RETENTION_SECONDS
                and len(self._snapshots) + reserve <= self.MAX_SNAPSHOTS
            ):
                break
            self._drop_snapshot(key)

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
        ticket = self._accept_attack(payload, caller_scope)
        return self._execute_attack(*ticket, cloud_client=cloud_client)

    def _accept_attack(self, payload, scope):
        workflow = self._build_workflow_input(payload)
        execution_mode = payload.get("execution_mode", "local_mcp")
        if execution_mode not in ("local_mcp", "agentarts_cloud"):
            raise OrchestratorError(
                "INVALID_INPUT",
                "execution_mode 仅支持 local_mcp 或 agentarts_cloud",
                422,
            )
        key = (scope, workflow["scenario_id"], workflow["rule_version"])
        with self._lock:
            repeated = key in self._generations
            self._trim_snapshots()
            self._drop_snapshot(key)
            generation = (object(), repeated)
            self._generations[key] = generation
        return key, generation, workflow, execution_mode

    def _execute_attack(self, key, generation, workflow_input, execution_mode, cloud_client=None):
        try:
            with self._lock:
                if self._generations.get(key) is not generation:
                    raise OrchestratorError("STALE_SNAPSHOT", "任务已被新请求替代", 409)
            return self._evaluate_attack(
                key, generation, workflow_input, execution_mode, cloud_client
            )
        except Exception:
            with self._lock:
                if self._generations.get(key) is generation:
                    self._drop_snapshot(key)
            raise

    def _evaluate_attack(self, key, generation, workflow_input, execution_mode, cloud_client):
        scenario_id = workflow_input["scenario_id"]
        rule_version = workflow_input["rule_version"]

        if execution_mode == "agentarts_cloud":
            cloud_query = {
                "scenario_id": scenario_id,
                "rule_version": rule_version,
                "request": workflow_input["request"],
            }
            if workflow_input.get("synthetic_state") is not None:
                cloud_query["synthetic_state"] = deepcopy(workflow_input["synthetic_state"])
            trace = uuid.uuid4().hex
            try:
                mcp_verifier.preflight()
                cloud_raw = invoke_workflow(cloud_query, client=cloud_client, request_id=trace)
            except AgentArtsClientError as exc:
                failure = {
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
                    "trace_ref": f"agentarts:{trace}",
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
                return self._save_attack(key, generation, workflow_input, failure)
            if (
                cloud_raw.get("source") == "LOCAL_REAL_MCP"
                and cloud_raw.get("execution_mode") == "local_mcp"
            ):
                attack_view = dict(
                    cloud_raw, source="AGENTARTS_CLOUD", execution_mode="agentarts_cloud"
                )
                attack_view.pop("independent_mcp", None)
                attack_view.pop("mcp_verification", None)
                attack_view["trace_ref"] = f"agentarts:{trace}"
                return self._save_attack(key, generation, workflow_input, attack_view, trace=trace)
            try:
                attack_view, cloud_snapshot = _normalize_cloud_response(cloud_raw, workflow_input)
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                raise OrchestratorError("EVIDENCE_CONFLICT", "画布证据结构无效") from exc
            attack_view["trace_ref"] = f"agentarts:{trace}"
            return self._save_attack(
                key, generation, workflow_input, attack_view, cloud_snapshot, trace=trace
            )

        aa = _agentarts()
        extended = aa["is_extended_payload"](workflow_input)
        if extended:
            report = aa["run_extended_audit"](deepcopy(workflow_input))
            attack_view = _normalize_extended_attack(report, workflow_input)
        else:
            report = aa["run"](deepcopy(workflow_input))
            attack_view = _normalize_standard_attack(report, workflow_input)

        return self._save_attack(key, generation, workflow_input, attack_view)

    def _save_attack(self, key, generation, workflow, attack, cloud=None, *, trace=None):
        plans = {}
        replay = []
        sid = workflow["scenario_id"]
        version = workflow["rule_version"]
        attack["attack_snapshot_id"] = uuid.uuid4().hex
        try:
            if attack["vulnerabilities"]:
                plans = confirm_attack(attack, workflow, cloud)
                unresolved = [
                    p
                    for p in attack["attack_plans"]
                    if p["plan_id"] not in plans
                    and (
                        p["missing_evidence_code"] != "READY"
                        or not _agentarts()["is_extended_payload"](workflow)
                    )
                ]
                if unresolved:
                    attack.update(
                        status="needs_review",
                        error={"code": "UNVERIFIED_RISK"},
                        message="仍有未证实计划，需补充证据。",
                        can_retest=False,
                        blue_patches=[],
                    )
                elif cloud is not None and cloud.get("retest_status") != "not_run":
                    replay = confirm_cloud(cloud, attack, plans)
                    attack.update(
                        blue_patches=replay[-1]["patches"],
                        message="画布已返回复测明细，请核对各轮结果。",
                    )
                elif attack["can_retest"]:
                    require(cloud is None, next(iter(plans)), "missing retest")
                    attack["blue_patches"] = [suggestion(attack, p, 1) for p in plans.values()]
                if attack["can_retest"]:
                    confirm_ready(attack, plans)
                    if trace and mcp_verifier.configured():
                        attack["independent_mcp"] = mcp_verifier.verify(
                            attack, cloud, replay, trace
                        )
                        attack["mcp_verification"] = {
                            "rounds": len(replay),
                            "release_version": cloud["release_version"],
                        }
                    attack.update(
                        raw_rule_text=workflow["request"]["raw_rule_text"],
                        scenario_type=workflow["request"]["scenario_type"],
                        synthetic_state=deepcopy(workflow.get("synthetic_state")),
                    )
            elif attack["can_retest"] or (cloud and cloud.get("retest_status") == "passed"):
                raise EvidenceConflict("unknown", "missing plans")
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            pid = getattr(exc, "plan_id", next(iter(plans), "unknown"))
            attack.update(
                scenario_id=sid,
                rule_version=version,
                status="needs_review",
                can_retest=False,
                blue_patches=[],
                evidence_verified=False,
                error={"code": "EVIDENCE_CONFLICT", "message": str(exc), "plan_id": pid},
                message="证据缺失或与复算冲突，需人工复核。",
                hourly_loss_curve_before=None,
                max_loss_before_cents=None,
                exposure_summary_before=None,
                brs_score_before=None,
                brs_components_before=None,
                stage_statuses=_stage_statuses_attack(
                    "needs_review", "EVIDENCE_CONFLICT", len(attack.get("parsed_rules", [])), 0, 0
                ),
            )
            for item in attack["vulnerabilities"]:
                item["status"] = "conflict"
                item["evidence_complete"] = False
                item.setdefault("evidence_gaps", []).append(str(exc))
        if not attack["can_retest"]:
            plans = {}
            replay = []
            attack["evidence_verified"] = False
        attack.update(brs_version=BRS_VERSION, brs_basis=BRS_BASIS)
        attack["assumptions"] = [
            item for item in attack.get("assumptions") or [] if "BRS" not in item
        ]
        if attack["can_retest"]:
            attack["brs_score_before"], attack["brs_components_before"] = compute_brs_components(
                attack["max_loss_before_cents"],
                attack["business_params"]["budget_cap_cents"],
                len(plans),
                len(attack["attack_plans"]),
            )
            for item in attack["vulnerabilities"]:
                item["title"] = finding_title(item["recalculated"], item["title"])
        else:
            attack.update(brs_score_before=None, brs_components_before=None)
        if (
            attack["can_retest"] or (attack.get("error") or {}).get("code") == "UNVERIFIED_RISK"
        ) and not _agentarts()["is_extended_payload"](workflow):
            for plan in scenario_plans(workflow)[1]:
                order = plan.get("simulate_promo_exploit")
                if not order or plan["strategy"] != "partial_refund":
                    continue
                audit = refund_audit(order, simulate_promo_exploit(order))
                attack["refund_audit"] = audit
                if not audit["high_risk"] and audit["allocation_delta_cents"] > 0:
                    attack["message"] = audit["reason"]
                    for cand in attack["candidates"]:
                        if cand["plan_id"] == plan["plan_id"]:
                            cand["title"] = audit["reason"]
        with self._lock:
            if self._generations.get(key) is not generation:
                raise OrchestratorError("STALE_SNAPSHOT", "已有更新的攻击请求，丢弃旧结果", 409)
            self._trim_snapshots(reserve=1)
            if len(self._snapshots) >= self.MAX_SNAPSHOTS:
                raise OrchestratorError("BUSY", "复测占用全部快照容量，请稍后再试", 429)
            self._snapshots[key] = {
                "updated_at": time.monotonic(),
                "attack": deepcopy(attack),
                "plans": deepcopy(plans),
                "replay": deepcopy(replay),
                "history": [],
                "active": {},
                "pending": None,
            }
        return attack

    def _resolve(self, snap, submitted):
        attack = snap["attack"]
        proposals = {p["plan_id"]: p for p in attack["blue_patches"]}
        if snap["history"]:
            proposals.update(snap["next"])
        bound = _bind_patches_to_plans(submitted, list(proposals.values()))
        active = dict(snap["active"])
        for pid, base in proposals.items():
            if pid not in bound and pid in active:
                continue
            patch = bound.get(pid, {})
            for field in ("suggestion_id", "suggestion_version", "original_rule_version"):
                if field in patch and patch[field] != base[field]:
                    raise OrchestratorError(
                        "PATCH_CONFLICT", f"{pid} 建议版本不匹配，请重新获取补丁", 409
                    )
            text = patch.get("after_text", base["before_text"]).strip()
            if patch and text == base["normalized_text"]:
                active[pid] = base
            else:
                active[pid] = dict(
                    base,
                    operation="unchanged",
                    parameters={},
                    after_text=text,
                    normalized_text=text,
                    suggestion_id=None,
                    mechanism="未匹配核准动作，保留原政策",
                )
        return active

    def _retest(self, snap, patches, number):
        attack = snap["attack"]
        if not attack["can_retest"]:
            if (attack.get("error") or {}).get("code") == "EVIDENCE_CONFLICT":
                err = attack["error"]
                if any("缺少复算输入" in v["evidence_gaps"] for v in attack["vulnerabilities"]):
                    return {
                        "scenario_id": attack["scenario_id"],
                        "original_rule_version": attack["rule_version"],
                        "rule_version": f"v{number + 1}",
                        "retest_status": "failed",
                        "status": "needs_review",
                        "remaining_vulnerabilities": None,
                        "can_retry": False,
                        "error": dict(err, code="PATCH_MODIFIED_REQUIRES_RERUN"),
                    }
                raise OrchestratorError(err["code"], err["message"], 422)
            raise OrchestratorError("RETEST_NOT_READY", "当前没有可复测的已确认计划")
        active = self._resolve(snap, patches)
        if (
            snap["history"]
            and snap["history"][-1]["verification"]["retest_passed"]
            and active == snap["active"]
        ):
            raise OrchestratorError("ROUND_CONFLICT", "该补丁已通过，请使用原幂等键重放", 409)
        cloud = attack["execution_mode"] == "agentarts_cloud"
        replay = snap["replay"]
        is_replay = bool(
            replay
            and number == 1
            and all(active[p["plan_id"]] == p for p in attack["blue_patches"])
        )
        if is_replay:
            history = deepcopy(replay)
        else:
            try:
                history = [*snap["history"], evaluate_round(snap["plans"], active, number)]
            except EvidenceConflict as exc:
                return {
                    "scenario_id": attack["scenario_id"],
                    "attack_snapshot_id": attack["attack_snapshot_id"],
                    "status": "failed",
                    "retest_status": "failed",
                    "can_retry": False,
                    "error": {
                        "code": "INVALID_INPUT",
                        "plan_id": exc.plan_id,
                        "message": exc.reason,
                    },
                }
        group = history[-1]
        worst = worst_result(group)
        v = group["verification"]
        passed = v["retest_passed"]
        low = v["ux_preservation_score"] < v["ux_threshold"]
        can_retry = not (passed or low or is_replay or len(history) >= 2)
        err = None
        if not passed:
            code = (
                "UX_REGRESSION_FAILED"
                if low
                else "MAX_RETRY_EXCEEDED"
                if len(history) >= 2
                else "RESIDUAL_RISK"
            )
            err = {
                "code": code,
                "message": {
                    "UX_REGRESSION_FAILED": "正常用户权益保留率低于 0.80，停止复测。",
                    "MAX_RETRY_EXCEEDED": "两轮后仍有残留风险，转人工复核。",
                    "RESIDUAL_RISK": "仍有未阻断路径，需增强修补。",
                }[code],
            }
        next_patches = (
            {pid: suggestion(attack, snap["plans"][pid], 2) for pid in group["remaining"]}
            if can_retry
            else {}
        )
        source = attack["source"] if is_replay else "LOCAL_REAL_MCP"
        remaining = []
        for row in group["results"]:
            if row["plan_id"] in group["remaining"]:
                plan = snap["plans"][row["plan_id"]]
                remaining.append(
                    _annotate_evidence(
                        {
                            "plan_id": row["plan_id"],
                            "rule_id": row["rule_id"],
                            "title": "补丁后仍有残余风险",
                            "severity": "high",
                            "status": "verified",
                            "steps": plan["steps"],
                            "precondition": "；".join(plan["preconditions"]),
                            "proof": _simulation_proof(row, source),
                        }
                    )
                )
        before = attack["max_loss_before_cents"]
        params = dict(
            attack["simulation_params"],
            loss_per_order_cents=worst["simulation"][attack["loss_source"]],
        )
        exposure = estimate_financial_exposure(params)
        after = exposure["max_loss_cents"]
        curve = [x["max_loss_cents"] for x in exposure["hourly_series"]]
        if not valid_curve(curve, after):
            raise OrchestratorError("EVIDENCE_CONFLICT", "复测曲线无效")
        rate = (before - after) / before if before else None
        bps = _agentarts()["reduction"](before, after) if before else None
        brs, parts = compute_brs_components(
            after,
            attack["business_params"]["budget_cap_cents"],
            len(remaining),
            len(attack["attack_plans"]),
        )
        status = "passed" if passed else "failed"
        for g in history:
            for row in g["results"]:
                if "verify_proof" in row:
                    continue
                row["verify_proof"] = {
                    "source": source,
                    "tool": "verify_rule_patch",
                    "tool_version": "0.1.0",
                    "input": row["verification_input"],
                    "output": row["verification"],
                }
                row["simulation_proof"] = _simulation_proof(row, source)
        result = {
            k: attack[k]
            for k in (
                "scenario_id",
                "attack_snapshot_id",
                "source",
                "execution_mode",
                "random_seed",
                "business_params",
                "raw_rule_text",
                "scenario_type",
                "synthetic_state",
                "brs_basis",
                "brs_version",
                "brs_components_before",
                "disclaimer",
                "trace_ref",
                "brs_score_before",
                "max_loss_before_cents",
                "hourly_loss_curve_before",
                "loss_source",
                "evidence_verified",
            )
        }
        result.update(
            {
                k: v[k]
                for k in (
                    "patch_effective",
                    "post_patch_loss_cents",
                    "normal_user_scenarios_total",
                    "normal_user_scenarios_preserved",
                    "ux_preservation_score",
                    "ux_threshold",
                )
            }
        )
        result.update(
            original_rule_version=attack["rule_version"],
            rule_version=group["version"],
            retest_mode="cloud_verified_replay"
            if is_replay
            else "local_reverified_after_edit"
            if cloud
            else "local_verified",
            status="completed" if passed else "needs_review",
            retest_status=status,
            error=err,
            simulation_params=params,
            simulation_params_before=attack["simulation_params"],
            retry_count=len(history) - 1 if passed or low else len(history),
            max_rounds=2,
            round_count=len(history),
            rounds=history,
            can_retry=can_retry,
            brs_score_after=brs,
            brs_components_after=parts,
            max_loss_after_cents=after,
            hourly_loss_curve_after=curve,
            exposure_reduction_rate=rate,
            exposure_reduction_bps=_serialize_bps(bps),
            remaining_vulnerabilities=remaining,
            blue_patches=group["patches"],
            next_patches=list(next_patches.values()),
            verification=v,
            proof=worst["simulation_proof"],
            retest_summary=f"第 {len(history)} 轮复测通过，已确认无残留路径。"
            if passed
            else err["message"],
            tool_calls=[
                {"tool": tool, "status": "ok"}
                for tool in ["verify_rule_patch", "simulate_promo_exploit"] * len(group["results"])
                + ["estimate_financial_exposure", "calculate_risk_metrics"]
            ],
            stage_statuses=_stage_statuses_retest(status),
        )
        snap.update(
            active=active,
            next=next_patches,
            history=history,
            terminal_error=err if not can_retry else None,
        )
        return result

    def _reserve(self, payload, scope):
        if not isinstance(payload, dict):
            raise OrchestratorError("INVALID_INPUT", "请求体必须为对象")
        sid = payload.get("scenario_id")
        version = payload.get("original_rule_version", "v1")
        seed = payload.get("random_seed")
        explicit = payload.get("idempotency_key")
        target = payload.get("target_round")
        patches = deepcopy(payload.get("patches"))
        if not isinstance(sid, str) or not isinstance(version, str) or type(seed) is not int:
            raise OrchestratorError("INVALID_INPUT", "场景、原版或随机种子无效")
        if explicit is not None and (not isinstance(explicit, str) or not explicit.strip()):
            raise OrchestratorError("INVALID_INPUT", "幂等键必须为非空字符串")
        if target is not None and type(target) is not int:
            raise OrchestratorError("INVALID_INPUT", "目标轮次必须为整数")
        if isinstance(patches, list):
            for p in patches:
                if isinstance(p, dict) and isinstance(p.get("after_text"), str):
                    p["after_text"] = p["after_text"].strip()
            patches.sort(key=lambda p: json.dumps(p, sort_keys=True))
        key = (scope, sid, version)
        with self._lock:
            self._trim_snapshots()
            live = self._snapshots.get(key)
            if live is None:
                raise OrchestratorError("SCENARIO_NOT_FOUND", "未找到攻击快照，请先启动攻防", 404)
            snapshot = live["attack"]["attack_snapshot_id"]
            if "attack_snapshot_id" not in payload and self._generations[key][1]:
                raise OrchestratorError("STALE_SNAPSHOT", "存在多个攻击版本，请提供快照 ID", 409)
            if payload.get("attack_snapshot_id", snapshot) != snapshot:
                raise OrchestratorError("STALE_SNAPSHOT", "攻击快照已过期，请重新发起复测", 409)
            if live["plans"] or live["attack"].get("can_retest"):
                try:
                    confirm_ready(live["attack"], live["plans"])
                except (ValueError, TypeError, AttributeError, KeyError) as exc:
                    raise OrchestratorError(
                        "EVIDENCE_CONFLICT", "攻击快照与已验证计划冲突"
                    ) from exc
            request = [scope, sid, version, snapshot, seed, patches]
            cache_key = (
                (scope, "explicit", explicit)
                if explicit
                else (scope, "implicit", _digest([request, target]))
            )
            record = self._requests.get(cache_key)
            number = (
                target
                if target is not None
                else record["number"]
                if record
                else len(live["history"]) + 1
            )
            digest = _digest([request, number])
            if record:
                if record["digest"] != digest:
                    raise OrchestratorError(
                        "IDEMPOTENCY_CONFLICT", "幂等键已绑定其他请求，请换新键重新发起复测", 409
                    )
                return record["future"], None
            if live.get("terminal_error"):
                err = live["terminal_error"]
                raise OrchestratorError(err["code"], err["message"], 409)
            error = live["attack"].get("error") or {}
            if not patches and error.get("code") == "EVIDENCE_CONFLICT":
                raise OrchestratorError(error["code"], error["message"])
            _validate_patches(patches)
            if seed != live["attack"]["random_seed"]:
                raise OrchestratorError("SEED_MISMATCH", "随机种子必须与攻击快照一致")
            if live["pending"]:
                raise OrchestratorError("RETEST_IN_PROGRESS", "该快照正在复测", 409)
            if len(live["history"]) >= 2 or number > 2:
                raise OrchestratorError("MAX_RETRY_EXCEEDED", "已达两轮复测上限", 409)
            if number != len(live["history"]) + 1:
                raise OrchestratorError("ROUND_CONFLICT", "目标轮次与快照不一致", 409)
            future = Future()
            work = deepcopy(live)
            live["pending"] = cache_key
            self._requests[cache_key] = {
                "digest": digest,
                "number": number,
                "future": future,
                "snapshot": snapshot,
            }
            return future, (key, live, work, patches, number, cache_key)

    def _complete(self, reservation):
        future, task = reservation
        if task is None:
            return deepcopy(future.result())
        key, live, work, patches, number, cache_key = task
        try:
            result = self._retest(work, patches, number)
            with self._lock:
                if self._snapshots.get(key) is not live:
                    raise OrchestratorError("STALE_SNAPSHOT", "快照已替换，丢弃过期复测结果", 409)
                live.update(deepcopy(work), updated_at=time.monotonic())
                future.set_result(deepcopy(result))
            return result
        except Exception as exc:
            with self._lock:
                live["pending"] = None
                self._requests.pop(cache_key, None)
            future.set_exception(exc)
            raise

    def run_retest(self, payload: dict, *, caller_scope: str = "default") -> dict:
        return self._complete(self._reserve(payload, caller_scope))

    def submit_job(self, action: str, payload: dict, *, caller_scope: str = "default") -> dict:
        if action not in ("attack", "retest"):
            raise OrchestratorError("INVALID_INPUT", "未知异步操作")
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
            active = sum("finished_at" not in item for item in self._jobs.values())
            if active >= min(self.MAX_ACTIVE_JOBS, self.MAX_JOBS):
                raise OrchestratorError("BUSY", "当前任务已满，请稍后重试", 429)
            ticket = self._accept_attack(payload, caller_scope) if action == "attack" else None
            reservation = self._reserve(payload, caller_scope) if action == "retest" else None
            self._trim_jobs(reserve=1)
            self._jobs[job_id] = record

        def worker():
            with self._lock:
                record.update(job_status="running", stage=action)
            try:
                output = self._execute_attack(*ticket) if ticket else self._complete(reservation)
                finished = {"job_status": "completed", "stage": "done", "result": output}
            except OrchestratorError as exc:
                finished = {
                    "job_status": "failed",
                    "stage": "failed",
                    "error": {
                        "code": exc.code,
                        "message": exc.message,
                        "status_code": exc.status_code,
                    },
                }
            except Exception:
                finished = {
                    "job_status": "failed",
                    "stage": "failed",
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": "任务执行异常",
                        "status_code": 500,
                    },
                }
            with self._lock:
                record.update(finished, finished_at=time.monotonic())

        if reservation and reservation[1] is None:
            reservation[0].add_done_callback(lambda _: worker())
        else:
            self._executor.submit(worker)
        return {"job_id": job_id, "action": action, "job_status": "queued"}

    def get_job(self, job_id: str, *, caller_scope: str = "default") -> dict:
        with self._lock:
            self._trim_jobs()
            record = self._jobs.get(job_id)
            if record is None or record["caller_scope"] != caller_scope:
                raise OrchestratorError("JOB_NOT_FOUND", f"未找到任务 {job_id}", 404)
            return {
                k: deepcopy(v)
                for k, v in record.items()
                if k not in ("caller_scope", "finished_at")
            }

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
                        "attack_snapshot_id": attack_res["attack_snapshot_id"],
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
