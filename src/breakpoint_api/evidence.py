import json
import re
from copy import deepcopy

from breakpoint_api.reporting import BRS_BASIS, BRS_VERSION, compute_brs_components
from breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch
from breakpoint_mcp.risk import calculate_risk_metrics, estimate_financial_exposure


class EvidenceConflict(ValueError):
    def __init__(self, plan_id, reason):
        super().__init__(f"{plan_id} · {reason}")
        self.plan_id = plan_id
        self.reason = reason


def same(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def require(condition, pid, reason):
    if not condition:
        raise EvidenceConflict(pid, reason)


_METRICS = {
    "brs_score_before",
    "brs_score_after",
    "financial_exposure_score",
    "exploitability_score",
    "impact_scope_score",
    "evidence_confidence_score",
    "exposure_reduction_rate",
    "ux_preservation_score",
}


def _matches_field(key, actual, expected):
    if key in _METRICS and type(expected) is float and type(actual) is int:
        return actual == expected
    if isinstance(expected, dict) and isinstance(actual, dict):
        return actual.keys() == expected.keys() and all(
            _matches_field(k, actual[k], v) for k, v in expected.items()
        )
    return same(actual, expected)


def check_fields(actual, expected, pid):
    for key, value in expected.items():
        require(key in actual and _matches_field(key, actual[key], value), pid, key)


def valid_curve(curve, peak):
    return (
        isinstance(curve, list)
        and len(curve) == 24
        and type(peak) is int
        and all(type(x) is int and x >= 0 for x in curve)
        and curve == sorted(curve)
        and curve[-1] == peak
    )


def verify_evidence_records(vulnerabilities: list[dict], plans=None, rules=None) -> dict:
    total = len(vulnerabilities)
    complete_count = 0
    recalc_match_count = 0
    failures = []
    for index, vuln in enumerate(vulnerabilities):
        plan_id = vuln.get("plan_id")
        rule_id = vuln.get("rule_id")
        steps = vuln.get("steps")
        proof = vuln.get("proof")
        label = plan_id if isinstance(plan_id, str) and plan_id else f"index:{index}"
        missing = []
        if not isinstance(plan_id, str) or not plan_id.strip():
            missing.append("plan_id")
        if not isinstance(rule_id, str) or not re.fullmatch(r"R\d+", rule_id):
            missing.append("rule_id")
        if (
            not isinstance(steps, list)
            or not steps
            or not all(isinstance(s, str) and s.strip() for s in steps)
        ):
            missing.append("steps")
        if not isinstance(proof, dict) or not proof.get("tool"):
            missing.append("proof.tool")
        if (
            not isinstance(proof, dict)
            or not isinstance(proof.get("input"), dict)
            or not proof["input"]
        ):
            missing.append("proof.input")
        if (
            not isinstance(proof, dict)
            or not isinstance(proof.get("output"), dict)
            or not proof["output"]
        ):
            missing.append("proof.output")
        if missing:
            failures.append({"plan_id": label, "reason": "MISSING:" + ",".join(missing)})
            continue
        complete_count += 1
        plan = plans.get(plan_id) if plans is not None else vuln.get("plan_snapshot")
        if not plan or plan.get("plan_id") != plan_id:
            failures.append({"plan_id": label, "reason": "MISSING:plan"})
            continue
        if plan["rule_id"] != rule_id or (rules is not None and rule_id not in rules):
            failures.append({"plan_id": label, "reason": "RULE_ID_MISMATCH"})
            continue
        if proof["tool"] != "simulate_promo_exploit":
            failures.append({"plan_id": label, "reason": "UNSUPPORTED_TOOL"})
            continue
        if proof.get("tool_version") not in ("0.1.0", "breakpoint_mcp 0.1.0"):
            failures.append({"plan_id": label, "reason": "TOOL_VERSION"})
            continue
        if steps != plan["steps"] or not same(proof["input"], plan["simulate_promo_exploit"]):
            failures.append({"plan_id": label, "reason": "PLAN_INPUT_MISMATCH"})
            continue
        try:
            recalculated = simulate_promo_exploit(proof["input"])
        except (ValueError, TypeError, KeyError):
            failures.append({"plan_id": label, "reason": "RECALC_ERROR"})
            continue
        output = proof["output"]
        mismatched = [
            key
            for key in recalculated
            if not same(output.get(key), recalculated[key]) or key not in output
        ]
        if mismatched:
            failures.append({"plan_id": label, "reason": "RECALC_MISMATCH:" + ",".join(mismatched)})
            continue
        recalc_match_count += 1
    return {
        "total": total,
        "complete_count": complete_count,
        "recalc_match_count": recalc_match_count,
        "completeness_rate": round(complete_count / total, 4) if total else None,
        "recalc_match_rate": round(recalc_match_count / total, 4) if total else None,
        "failures": failures,
    }


def scenario_plans(workflow):
    from agentarts.agents.parser.guard import parse_fixture
    from agentarts.agents.policy import plans_for
    from agentarts.workflow.coverage import build_plans, extended

    parser = parse_fixture(workflow["request"]["raw_rule_text"])
    args = dict(workflow, parser=parser)
    plans = build_plans(args) if extended(workflow) else plans_for(args)
    return parser["parsed_rules"], plans


def confirm_exposure(params, peak, curve, summary, pid):
    exposure = estimate_financial_exposure(params)
    points = [h["max_loss_cents"] for h in exposure.pop("hourly_series")]
    require(valid_curve(curve, peak) and same(curve, points), pid, "hourly_loss_curve")
    if params["has_budget_cap"]:
        require(peak <= params["budget_cap_cents"], pid, "budget_cap_cents")
    if summary is not None:
        check_fields(exposure, summary, pid)
    return exposure


def confirm_scores(attack, workflow, cloud, pid):
    from agentarts.workflow.adapter import risk_request
    from agentarts.workflow.coverage import extended
    from agentarts.workflow.offline_runner import read

    demo = not extended(workflow) and workflow["request"] == read("main_case.json")
    parts = read("demo_brs.json") if demo else {}
    risk = calculate_risk_metrics(risk_request(parts))
    if cloud is not None:
        if cloud.get("retest_status") == "not_run":
            return
        expected = {
            "role_checks": dict.fromkeys(("Parser", "Red", "Judge", "Blue", "Retest"), "matched")
        }
        if "brs_version" in cloud:
            cap = workflow["request"]["business_params"]["budget_cap_cents"]
            count = len(attack["attack_plans"])
            before, parts = compute_brs_components(
                attack["max_loss_before_cents"], cap, len(attack["vulnerabilities"]), count
            )
            after, post = compute_brs_components(
                cloud["max_loss_after_cents"],
                cap,
                len(cloud["verification"]["remaining_attack_paths"]),
                count,
            )
            expected.update(
                brs_version=BRS_VERSION,
                brs_basis=BRS_BASIS,
                brs_score_before=before,
                brs_components=parts,
                brs_components_before=parts,
                brs_score_after=after,
                brs_components_after=post,
            )
        else:
            expected.update(
                brs_score_before=risk["brs_score"],
                brs_components=risk["brs_components"],
                brs_score_after=calculate_risk_metrics({})["brs_score"],
            )
        check_fields(cloud, expected, pid)
        return
    if "brs_version" in attack:
        check_fields(attack, {"brs_version": BRS_VERSION, "brs_basis": BRS_BASIS}, pid)
    if extended(workflow) or "brs_version" in attack:
        score, normalized = compute_brs_components(
            attack["max_loss_before_cents"],
            attack["business_params"]["budget_cap_cents"],
            len(attack["vulnerabilities"]),
            len(attack["attack_plans"]),
        )
    else:
        score = risk["brs_score"] if demo else None
        normalized = {
            ("impact" if k == "scope" else k): parts.get(k)
            for k in ("exposure", "exploitability", "scope", "confidence")
        }
    check_fields(attack, {"brs_score_before": score, "brs_components_before": normalized}, pid)
    require(not attack.get("role_checks"), pid, "unexpected role_checks")


def confirm_findings(attack, label):
    require(not attack.get("review_role"), label, "review_role")
    findings = attack["vulnerabilities"]
    verified = {v["plan_id"] for v in findings}
    candidates = attack["candidates"]
    require(
        verified
        and len(verified) == len(findings)
        and all(v.get("status") == "verified" for v in findings),
        label,
        "verified findings",
    )
    require(
        isinstance(candidates, list)
        and all(
            c.get("status") == "candidate" and c["plan_id"] not in verified for c in candidates
        ),
        label,
        "candidate overlap",
    )
    return verified


def confirm_ready(attack, plans):
    label = next(iter(plans), "unknown")
    check_fields(
        attack,
        {"status": "completed", "error": None, "can_retest": True, "evidence_verified": True},
        label,
    )
    require(confirm_findings(attack, label) == set(plans), label, "verified plan set")


def confirm_attack(attack, workflow, cloud=None):
    findings = attack["vulnerabilities"]
    label = findings[0].get("plan_id") or "unknown"
    confirm_findings(attack, label)
    require(not (cloud or {}).get("review_role"), label, "review_role")
    if attack.get("can_retest"):
        check_fields(attack, {"status": "completed", "error": None}, label)
        if cloud is None and attack["execution_mode"] == "agentarts_cloud":
            check_fields(
                attack,
                {
                    "raw_rule_text": workflow["request"]["raw_rule_text"],
                    "synthetic_state": workflow.get("synthetic_state"),
                    "scenario_type": workflow["request"]["scenario_type"],
                    "evidence_verified": True,
                },
                label,
            )
    rules, plans = scenario_plans(workflow)
    check_fields(
        attack,
        {
            "scenario_id": workflow["scenario_id"],
            "rule_version": workflow["rule_version"],
            "business_params": workflow["request"]["business_params"],
            "random_seed": workflow["request"]["random_seed"],
            "parsed_rules": rules,
        },
        label,
    )
    by_id = {p["plan_id"]: p for p in plans}
    checked = verify_evidence_records(findings, by_id, {r["rule_id"] for r in rules})
    if checked["failures"]:
        err = checked["failures"][0]
        raise EvidenceConflict(err["plan_id"], err["reason"])
    confirmed = []
    for plan in plans:
        order = plan["simulate_promo_exploit"]
        if order is None:
            continue
        result = simulate_promo_exploit(order)
        if "state" in order:
            verified = result["rule_violation"] or result["exploit_gain_cents"] > 0
        else:
            verified = (
                plan["strategy"] == "partial_refund"
                and result["merchant_loss_cents"] > 0
                and result["exploit_gain_cents"] > 0
            )
        if verified:
            confirmed.append(plan["plan_id"])
    require(sorted(v["plan_id"] for v in findings) == sorted(confirmed), label, "verified plan set")
    for v in findings:
        plan = by_id[v["plan_id"]]
        v["plan_snapshot"] = deepcopy(plan)
        v["recalculated"] = simulate_promo_exploit(plan["simulate_promo_exploit"])
    attack["attack_plans"] = plans
    peak = attack["max_loss_before_cents"]
    b = attack["business_params"]
    basis = dict(
        by_id[label].get("estimate_financial_exposure")
        or {
            "expected_orders": b["expected_orders"],
            "exploit_difficulty": 3,
            "has_budget_cap": True,
            "budget_cap_cents": b["budget_cap_cents"],
            "time_horizon_hours": 24,
            "simulation_runs": 5000,
            "random_seed": attack["random_seed"],
            "loss_source": "exploit_gain_cents",
        }
    )
    attack["loss_source"] = basis.pop("loss_source")
    basis["loss_per_order_cents"] = max(
        v["proof"]["output"][attack["loss_source"]] for v in findings
    )
    params = attack["simulation_params"]
    require(isinstance(params, dict), label, "simulation_params")
    summary = attack.get("exposure_summary_before")
    exposure = confirm_exposure(basis, peak, attack["hourly_loss_curve_before"], summary, label)
    if attack["execution_mode"] == "agentarts_cloud":
        require(same(summary, exposure), label, "exposure_summary")
    require(
        same(params, basis) or same(params, exposure["simulation_parameters"]),
        label,
        "simulation_params",
    )
    confirm_scores(attack, workflow, cloud, label)
    attack["evidence_verified"] = True
    attack["exposure_summary_before"] = exposure
    attack["simulation_params"] = basis
    return {k: by_id[k] for k in confirmed}


def suggestion(attack, plan, number):
    from agentarts.agents.policy import refund_operation, render_patch
    from agentarts.workflow.coverage import bind_action, make_patch

    rid = plan["rule_id"]
    pid = plan["plan_id"]
    rules = attack["parsed_rules"]
    if plan["strategy"] == "partial_refund":
        text = next(r["text"] for r in rules if r["rule_id"] == rid)
        op = refund_operation(rules, rid, number > 1)
        patch = dict(plan_id=pid, target_rule_id=rid, operation=op, **render_patch(text, op))
    else:
        retry = plan["strategy"] == "returns" and (
            number > 1 or plan["simulate_promo_exploit"]["state"]["enforced"]
        )
        patch = make_patch({"parser": {"parsed_rules": rules}}, plan, retry)
    return bind_action(patch, attack["rule_version"], f"v{number + 1}")


def normal_pairs(before, after):
    from agentarts.workflow.coverage import normal_pairs as extended_pairs

    if "state" in before:
        return extended_pairs(before, after)
    from agentarts.workflow.engine import ROOT

    path = ROOT / "examples" / "normal_user_baseline.json"
    rows = json.loads(path.read_text(encoding="utf-8"))["scenarios"]
    target = "after" if after["refund_policy"]["recalculate_or_claw_back_benefit"] else "before"
    return [{"before": row["before"], "after": row[target]} for row in rows]


def evaluate_round(plans, patches, number):
    from agentarts.workflow.coverage import apply_action

    rows = []
    for pid, plan in plans.items():
        before = plan["simulate_promo_exploit"]
        patch = patches[pid]
        after = before if not patch["parameters"] else apply_action(before, patch)
        try:
            inputs = {
                "attack_before": before,
                "attack_after": after,
                "normal_user_scenarios": normal_pairs(before, after),
                "ux_threshold": 0.8,
            }
            verification = verify_rule_patch(inputs)
            simulation = simulate_promo_exploit(after)
        except ValueError as exc:
            raise EvidenceConflict(
                pid, f"verify_rule_patch.normal_user_scenarios / attack_after: {exc}"
            ) from exc
        rows.append(
            {
                "plan_id": pid,
                "rule_id": plan["rule_id"],
                "before": before,
                "after": after,
                "patch": patch,
                "verification_input": inputs,
                "verification": verification,
                "simulation": simulation,
            }
        )
    remaining = [
        x["plan_id"]
        for x in rows
        if not x["verification"]["patch_effective"]
        or x["simulation"]["exploit_gain_cents"]
        or x["simulation"].get("rule_violation")
    ]
    weakest = min((x["verification"] for x in rows), key=lambda v: v["ux_preservation_score"])
    agg = dict(
        weakest,
        patch_effective=not remaining,
        remaining_attack_paths=remaining,
        retest_passed=not remaining and all(x["verification"]["retest_passed"] for x in rows),
        post_patch_loss_cents=max(x["simulation"]["merchant_loss_cents"] for x in rows),
    )
    return {
        "version": f"v{number + 1}",
        "patches": [x["patch"] for x in rows],
        "results": rows,
        "remaining": remaining,
        "verification": agg,
    }


def worst_result(group):
    return max(
        group["results"],
        key=lambda x: (
            x["simulation"]["exploit_gain_cents"],
            x["simulation"]["merchant_loss_cents"],
        ),
    )


def confirm_cloud(cloud, attack, plans):
    pid = next(iter(plans))
    check_fields(
        cloud,
        {
            "scenario_id": attack["scenario_id"],
            "rule_version": attack["rule_version"],
            "random_seed": attack["random_seed"],
            "business_params": attack["business_params"],
            "engine": "breakpoint_mcp 0.1.0",
        },
        pid,
    )
    for v in cloud["vulnerabilities"]:
        plan = plans[v["plan_id"]]
        check_fields(
            v,
            {"status": "verified", "strategy": plan["strategy"], "rule_ids": plan["rule_ids"]},
            v["plan_id"],
        )
    history = cloud.get("rounds")
    require(isinstance(history, list) and 1 <= len(history) <= 2, pid, "rounds")
    expected = []
    for number, current in enumerate(history, 1):
        patches = {k: suggestion(attack, p, number) for k, p in plans.items()}
        group = evaluate_round(plans, patches, number)
        rows = current.get("results")
        require(isinstance(rows, list) and len(rows) == len(plans), pid, "round plan set")
        by_id = {x["plan_id"]: x for x in rows}
        for row in group["results"]:
            key = row["plan_id"]
            check_fields(by_id.get(key, {}), row, key)
        check_fields(current, {k: v for k, v in group.items() if k != "results"}, pid)
        expected.append(group)
        v = group["verification"]
        low = v["ux_preservation_score"] < v["ux_threshold"]
        retry = (
            number == 1
            and not low
            and any(
                plans[k]["strategy"] == "partial_refund"
                or (
                    plans[k]["strategy"] == "returns"
                    and not patches[k]["parameters"].get("cumulative")
                )
                for k in group["remaining"]
            )
        )
        require(retry == (number < len(history)), pid, "round count")
    ok = v["retest_passed"]
    code = (
        None
        if ok
        else "UX_REGRESSION_FAILED"
        if low
        else "MAX_RETRY_EXCEEDED"
        if number == 2
        else "RESIDUAL_RISK"
    )
    worst = worst_result(group)["simulation"]
    residual = [x for x in group["results"] if x["plan_id"] in group["remaining"]]
    check_fields(
        cloud,
        {
            "verification": v,
            "patch_version": group["version"],
            "blue_patches": group["patches"],
            "status": "completed" if ok else "needs_review",
            "retest_status": "passed" if ok else "failed",
            "retry_count": number - 1 if ok or low else number,
            "ux_preservation_score": v["ux_preservation_score"],
            "simulation_after": worst,
            "merchant_loss_after_cents": worst["merchant_loss_cents"],
            "exploit_gain_after_cents": worst["exploit_gain_cents"],
            "remaining_vulnerabilities": residual,
        },
        pid,
    )
    check_fields(cloud, {"error": {"code": code} if code else None}, pid)
    after = cloud["max_loss_after_cents"]
    params = dict(attack["simulation_params"], loss_per_order_cents=worst[attack["loss_source"]])
    summary = cloud["exposure_summary_after"]
    require(
        same(
            summary, confirm_exposure(params, after, cloud["hourly_loss_curve_after"], summary, pid)
        ),
        pid,
        "exposure_summary_after",
    )

    primary = max(
        attack["vulnerabilities"], key=lambda x: x["proof"]["output"]["exploit_gain_cents"]
    )["proof"]["output"]
    before = attack["max_loss_before_cents"]
    check_fields(
        cloud,
        {
            "merchant_loss_before_cents": primary["merchant_loss_cents"],
            "exploit_gain_before_cents": primary["exploit_gain_cents"],
            "exposure_reduction_rate": (before - after) / before if before else None,
        },
        pid,
    )
    return expected
