import json
from copy import deepcopy
from decimal import ROUND_HALF_UP, Decimal
from hashlib import sha256

from agentarts.contracts.validation import validate
from agentarts.workflow.adapter import (
    BINDING,
    EST,
    RISK,
    SIM,
    VERIFY,
    approved_scenarios,
    check_normal,
    local_transport,
    risk_request,
    validate_response,
    verify_request,
)

SOURCE = "LOCAL_REAL_MCP"
HARNESS = "LOCAL_TEST_HARNESS_ONLY"


WEIGHTS = {"exposure": 35, "exploitability": 25, "scope": 20, "confidence": 20}
NA = "N/A"
TRACE_PREFIX = {SOURCE: "local:", HARNESS: "test:"}
SUCCESS = {SOURCE: "本地真实引擎复测通过", HARNESS: "离线替身分支通过"}
ERRORS = {
    "INVALID_INPUT": "工作流输入、评分分项或样本无效",
    "INVALID_MCP_RESPONSE": "BRS 证据不一致",
    "EVIDENCE_CONFLICT": "证据冲突，须复核",
    "UNVERIFIED_RISK": "缺少完整复现证据，未执行复测",
    "UX_REGRESSION_FAILED": "正常样本保留分不足 0.80，停止复测",
    "MAX_RETRY_EXCEEDED": "两轮复测仍未通过，转人工复核",
    "NO_PROMO_RULE": "无可识别促销条款",
    "NODE_FAILED": "节点异常，执行已停止",
}
BLOCKED_INPUT = "输入含不可用内容"
KB_FAILED = "知识库不可用，已停止"
ROLE_ERROR = " 超时或输出未通过契约和证据检查"


def _trusted_error(code, message):
    if code in BINDING["errors"] and message in {
        name + " " + BINDING["errors"][code] for name in BINDING["tools"]
    }:
        return True
    if code in ("INVALID_AGENT_OUTPUT", "AGENT_TIMEOUT"):
        return message in {
            name + ROLE_ERROR for name in ("parser", "red", "judge", "blue", "retest")
        }
    return (
        message == ERRORS.get(code)
        or (code == "NO_PROMO_RULE" and message == BLOCKED_INPUT)
        or (code == "NODE_FAILED" and message == KB_FAILED)
    )


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    return sha256(
        json.dumps(
            value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    ).hexdigest()


def components(parts):
    _require(isinstance(parts, dict), "BRS 分项应为对象")
    complete = {**dict.fromkeys(WEIGHTS, NA), **parts}
    validate("brs_components", complete)
    return complete


def brs(parts):
    parts = components(parts)
    if NA in parts.values():
        return NA
    return local_transport(RISK, risk_request(parts))["brs_score"]


def _basis_points(numerator, denominator):
    if not denominator:
        return NA
    return int((Decimal(numerator) * 10000 / denominator).to_integral_value(rounding=ROUND_HALF_UP))


def reduction(before, after):
    for amount in (before, after):
        validate("money_cents", amount)
    return _basis_points(before - after, before)


def curve(exposure):
    return [
        {"hour": h["hour"], "loss_cents": h["max_loss_cents"]} for h in exposure["hourly_series"]
    ]


def next_version(version, round_number):
    validate("rule_version", version)
    result = "v" + str(int(version[1:]) + round_number)
    validate("rule_version", result)
    return result


def patched_order(plan, patches):
    _require(
        len(patches) == 1
        and patches[0]["plan_id"] == plan["plan_id"]
        and patches[0]["target_rule_id"] == plan["rule_id"]
        and patches[0]["operation"] in ("recalculate_refund", "recheck_single_refund"),
        "补丁目标错误",
    )
    order = deepcopy(plan[SIM])
    order["refund_policy"]["recalculate_or_claw_back_benefit"] = True
    return order


def evidence_completeness_bps(findings):
    from agentarts.agents.guards import check_proof

    _require(isinstance(findings, list), "漏洞集应为数组")
    complete = 0
    for row in findings:
        try:
            validate("vulnerability", row)
            proof = row["evidence"]
            check_proof(proof)
            if all(row[k] == proof[k] for k in ("rule_id", "plan_id")):
                complete += 1
        except ValueError:
            continue
    return _basis_points(complete, len(findings))


def _context(report):
    return {k: report[k] for k in ("scenario_id", "rule_version")}


def _parser(report):
    return dict(
        _context(report),
        reason="OK",
        **{k: report[k] for k in ("parsed_rules", "missing_fields", "assumptions")},
    )


def _check_attack(r):
    from agentarts.agents.guards import check_plans, check_proof, check_role
    from agentarts.agents.parser.guard import validate_parse

    plans = {p["plan_id"]: p for p in r["attack_plans"]}
    _require(len(plans) == len(r["attack_plans"]), "重复计划")
    request = r["request_snapshot"]
    if request == NA:
        _require(
            not (plans or r["parsed_rules"] or r["missing_fields"] or r["assumptions"]),
            "缺少原文快照",
        )
    else:
        _require(
            request["random_seed"] == r["random_seed"]
            and request["business_params"] == r["business_params"],
            "请求参数漂移",
        )
        validate_parse(request["raw_rule_text"], _parser(r))
        if plans or r["status"] == "completed":
            check_plans({"parser": _parser(r), "request": request}, list(plans.values()))
    findings = r["vulnerabilities"]
    ids = [x["plan_id"] for x in r["candidates"] + findings]
    _require(len(ids) == len(plans) and set(ids) == plans.keys(), "裁决重复或遗漏")
    _require(all(x == plans[x["plan_id"]] for x in r["candidates"]), "候选与原始计划不符")
    _require(set(r["conflicts"]) <= {c["plan_id"] for c in r["candidates"]}, "冲突归属错误")
    sims = {}
    for row in r["simulations"]:
        pid = row["plan_id"]
        _require(pid in plans and pid not in sims and plans[pid][SIM] is not None, "无效复现")
        sims[pid] = validate_response(SIM, plans[pid][SIM], row["result"])
    if r["status"] == "completed":
        _require(findings and not (r["candidates"] or r["conflicts"]), "未完成裁决")
    for finding in findings:
        pid = finding["plan_id"]
        plan = plans[pid]
        _require(
            all(finding[k] == plan[k] for k in ("rule_id", "preconditions", "steps")),
            "复现路径不符",
        )
        proof = finding["evidence"]
        check_proof(proof, plan=plan, source=r["source"])
        _require(sims.get(pid) == proof["result"], "证据与计算不符")

    fields = ("simulation_params", "max_loss_before_cents", "hourly_loss_curve_before")
    expected = (NA, NA, NA)
    if findings and not r["conflicts"]:
        worst = max(
            (f["evidence"] for f in findings), key=lambda p: p["exposure"]["max_loss_cents"]
        )
        expected = (
            worst["exposure_request"],
            worst["exposure"]["max_loss_cents"],
            curve(worst["exposure"]),
        )
    _require(tuple(r[k] for k in fields) == expected, "敞口口径不符")
    score = NA
    if findings and not (r["conflicts"] or r["candidates"]):
        parts = r["brs_components"]
        if r["brs_basis"] == "demo":
            from agentarts.workflow.offline_runner import read

            _require(
                parts == read("demo_brs.json") and request == read("main_case.json"), "演示分项不符"
            )
        elif r["brs_basis"] == NA:
            _require(parts == components({}), "缺少评分依据")
        result = validate_response(RISK, risk_request(parts), r["risk_before"])
        score = result["brs_score"]
    else:
        _require(r["risk_before"] == NA, "缺证不得评分")
    _require(r["brs_score_before"] == score, "BRS 与工具分歧")
    if not r.get("rounds") and (
        r["blue_patches"]
        or r["investigation_suggestions"]
        or r["status"] == "completed"
        or (r["error"] or {}).get("code") == "UNVERIFIED_RISK"
    ):
        check_role(
            "blue",
            _blue_input(r, [], []),
            dict(
                _context(r),
                blue_patches=r["blue_patches"],
                investigation_suggestions=r["investigation_suggestions"],
            ),
        )


def _blue_input(r, previous, remaining):
    from agentarts.knowledge.search import retrieve

    _require(isinstance(r["request_snapshot"], dict), "缺少 Blue 的原始请求")
    query = r["request_snapshot"]["raw_rule_text"] + " " + " ".join(r["missing_fields"])
    return dict(
        _context(r),
        parser=_parser(r),
        vulnerabilities=r["vulnerabilities"],
        candidates=r["candidates"],
        knowledge=retrieve("C", query),
        retry_count=int(bool(previous)),
        previous_patches=previous,
        remaining_attack_paths=remaining,
    )


def _check_rounds(r, normal):
    from agentarts.agents.guards import check_role

    rounds = r["rounds"]
    error = (r["error"] or {}).get("code")
    if error in ("MAX_RETRY_EXCEEDED", "UX_REGRESSION_FAILED"):
        _require(
            rounds
            and rounds[-1]["verification"] != NA
            and rounds[-1]["verdict"] != NA
            and rounds[-1]["verdict"]["reason"] == error,
            "复核终态缺少对应决策",
        )
        _require(error != "MAX_RETRY_EXCEEDED" or len(rounds) == 2, "尚未耗尽两轮")
    if error == "UNVERIFIED_RISK":
        _require(
            not rounds and (r["candidates"] or not r["vulnerabilities"]), "未验证路径不可进入复测"
        )
    if error != "INVALID_INPUT":
        if normal is None:
            normal = approved_scenarios()
        else:
            check_normal(normal)
        _require(r["baseline_digest"] == digest(normal), "基准与快照不符")
    if not rounds:
        _require(
            r["retry_count"] == 0
            and r["patch_version"] == NA
            and r["retest_status"] != "passed"
            and error not in ("MAX_RETRY_EXCEEDED", "UX_REGRESSION_FAILED"),
            "未复测却标记结果",
        )
    else:
        _require(
            len(r["attack_plans"]) == len(r["vulnerabilities"]) == 1
            and not (r["candidates"] or r["conflicts"]),
            "复测路径不唯一",
        )
        _require(
            r["retry_count"] == (2 if error == "MAX_RETRY_EXCEEDED" else len(rounds) - 1)
            or (r["status"] == "failed" and r["retry_count"] == len(rounds) == 1),
            "重试次数不符",
        )
    previous, remaining = [], []
    expected = {
        "verification": NA,
        "max_loss_after_cents": NA,
        "hourly_loss_curve_after": NA,
        "exposure_reduction_rate": NA,
        "exposure_reduction_bps": NA,
        "brs_score_after": NA,
        "ux_preservation_score": NA,
        "remaining_vulnerabilities": [],
    }
    for i, snap in enumerate(rounds):
        number = i + 1
        last = number == len(rounds)
        version = next_version(r["rule_version"], number)
        _require(snap["patch_version"] == version, "补丁版本不符")
        blue = snap["blue"]
        blue_input = _blue_input(r, previous, remaining)
        check_role("blue", blue_input, blue)
        _event(r, "Blue", number, blue_input, blue)
        previous = blue["blue_patches"]
        if last:
            _require(
                r["patch_version"] == version
                and r["blue_patches"] == previous
                and r["investigation_suggestions"] == blue["investigation_suggestions"],
                "当前补丁不符",
            )
        plan = r["attack_plans"][0]
        active = snap["patch_applied"]
        _require(
            active or r["source"] == HARNESS or previous[0]["operation"] == "retain_refund",
            "正式复测不可跳过补丁",
        )
        after = patched_order(plan, previous) if active else plan[SIM]
        args = verify_request(plan[SIM], after, normal)
        vx, sim, exp, metrics, verdict = (
            snap[k] for k in ("verification", "simulation", "exposure", "metrics", "verdict")
        )
        nodes = [(VERIFY, vx), (SIM, sim), (EST, exp), (RISK, metrics), ("Retest", verdict)]
        for index, (node, value) in enumerate(nodes):
            if value == NA:
                _require(
                    last
                    and error
                    and r["retest_status"] == "failed"
                    and all(v == NA for _, v in nodes[index:]),
                    "复测记录断层",
                )
                _event(r, node, number, args, error, r["status"])
                break
            _event(r, node, number, args, value)
            if node == "Retest":
                check_role("retest", args, verdict, inactive_patch=not active)
                continue
            validate_response(
                node,
                args,
                value,
                baseline=r["simulation_params"] if node in (EST, VERIFY) else None,
            )
            if node == VERIFY:
                cap = r["simulation_params"].get("budget_cap_cents")
                _require(cap is None or vx["post_patch_loss_cents"] <= cap, "复测超过预算")
                if r["source"] == SOURCE:
                    _require(vx == local_transport(VERIFY, args), "正式复测与重放不符")
                remaining = [plan["plan_id"]] if vx["remaining_attack_paths"] else []
                args = after
            elif node == SIM:
                _require(
                    sim["valid"] and sim["merchant_loss_cents"] == vx["post_patch_loss_cents"],
                    "单笔复测损失不符",
                )
                args = dict(r["simulation_params"], loss_per_order_cents=sim["exploit_gain_cents"])
            elif node == EST:
                args = risk_request({}, r["max_loss_before_cents"], exp["max_loss_cents"])
            elif node == RISK:
                args = dict(
                    _context(r),
                    patch_version=version,
                    retry_count=i,
                    verification=vx,
                    max_loss_before_cents=r["max_loss_before_cents"],
                    max_loss_after_cents=exp["max_loss_cents"],
                    attack_after=after,
                )
        if verdict == NA:
            break
        route = verdict["decision"]
        _event(
            r,
            "Decision",
            number,
            verdict,
            route,
            "needs_review" if route == "needs_review" else "ok",
        )
        if route == "retry":
            _require(
                i == 0 and (not last or (r["status"] == "failed" and r["retry_count"] == 1)),
                "错误重试",
            )
            continue
        _require(
            last
            and (
                (route == "passed" and r["status"] == "completed")
                or (
                    route == "needs_review"
                    and r["status"] == "needs_review"
                    and error == verdict["reason"]
                    and r["retest_status"] == "failed"
                )
            ),
            "决策与终态不符",
        )
        expected.update(
            verification=vx,
            max_loss_after_cents=exp["max_loss_cents"],
            hourly_loss_curve_after=curve(exp),
            brs_score_after=metrics["brs_score"],
            exposure_reduction_rate=metrics["exposure_reduction_rate"],
            exposure_reduction_bps=verdict["exposure_reduction_bps"],
            ux_preservation_score=vx["ux_preservation_score"],
            remaining_vulnerabilities=remaining,
        )
    _require(all(r[k] == v for k, v in expected.items()), "复测结果与快照不符")


def _event(report, node, number, inputs, outputs, status="ok"):
    if "trace" not in report:
        return
    rows = [e for e in report["trace"] if e["node"] == node and e["round"] == number]
    _require(
        len(rows) == 1
        and rows[0]["status"] == status
        and rows[0]["input_digest"] == digest(inputs)
        and rows[0]["output_digest"] == digest(outputs),
        node + " 输入或输出摘要不匹配",
    )


def reconcile(report, *, expected_input=None, retest=True, normal=None):
    from agentarts.scripts.safety_scan import sensitive

    _require(
        report["source"] in (SOURCE, HARNESS)
        and report["trace_ref"] == TRACE_PREFIX[report["source"]] + report["scenario_id"],
        "来源或 Trace 引用错误",
    )
    _require(not sensitive(report["scenario_id"]), "标识符不可用")
    request = report["request_snapshot"]
    _require(request == NA or not sensitive(request["raw_rule_text"]), "不可保存敏感内容")
    if retest:
        summary = report["error"]["message"] if report["error"] else SUCCESS[report["source"]]
        _require(report["retest_summary"] == summary, "复测摘要与终态不符")
    if report["error"]:
        _require(_trusted_error(**report["error"]), "错误消息与错误码不符")
        review = {
            "MCP_NOT_CONNECTED",
            "MAX_RETRY_EXCEEDED",
            "UX_REGRESSION_FAILED",
            "UNVERIFIED_RISK",
            "EVIDENCE_CONFLICT",
        }
        _require(
            (report["error"]["code"] in review) == (report["status"] == "needs_review"),
            "错误与终态矛盾",
        )
    if expected_input is not None:
        validate("workflow_input", expected_input)
        for k, v in _context(report).items():
            _require(expected_input[k] == v, "报告上下文错误")
        for k in ("random_seed", "business_params"):
            _require(report[k] == expected_input["request"][k], "模拟参数漂移")
        if report["request_snapshot"] != NA:
            _require(report["request_snapshot"] == expected_input["request"], "原始请求变化")
    _check_attack(report)
    if retest:
        _check_rounds(report, normal)


def _check_trace(r, expected_input):
    trace = r["trace"]
    _require(
        len(trace) >= 3
        and trace[0]["node"] == "Start"
        and [e["node"] for e in trace[-2:]] == ["Report", "End"],
        "调用链缺少入口或终点",
    )
    _require([e["round"] for e in trace] == sorted(e["round"] for e in trace), "Trace 轮次乱序")
    block = ["Blue", VERIFY, SIM, EST, RISK, "Retest", "Decision"]
    for number in (1, 2):
        actual = [e["node"] for e in trace[:-2] if e["round"] == number]
        _require(actual == block[: len(actual)], "轮内执行顺序不符")
    for i, event in enumerate(trace, 1):
        _require(
            event["sequence"] == i and all(event[k] == v for k, v in _context(r).items()),
            "Trace 序号或上下文不匹配",
        )
    if expected_input is not None or r["request_snapshot"] != NA:
        _event(
            r,
            "Start",
            0,
            expected_input or dict(_context(r), request=r["request_snapshot"]),
            _context(r),
        )
    if r["status"] == "completed":
        _require(all(e["status"] == "ok" for e in trace), "存在未通过节点")
        from agentarts.knowledge.search import retrieve

        ctx = _context(r)
        request = r["request_snapshot"]
        parser = _parser(r)
        query = request["raw_rule_text"] + " "
        glossary = retrieve("B", query)
        _event(r, "KBB", 0, query, glossary)
        _event(r, "Parser", 0, dict(ctx, request=request, knowledge=glossary), parser)
        query += " ".join(r["missing_fields"])
        cards = retrieve("A", query)
        _event(r, "KBA", 0, query, cards)
        _event(
            r,
            "Red",
            0,
            dict(ctx, parser=parser, request=request, knowledge=cards),
            dict(ctx, attack_plans=r["attack_plans"]),
        )
        judge = dict(
            ctx,
            parser=parser,
            request=request,
            source=r["source"],
            knowledge=glossary,
            attack_plans=r["attack_plans"],
            brs_components=r["brs_components"],
            mcp_proofs=[v["evidence"] for v in r["vulnerabilities"]],
        )
        _event(
            r,
            "Judge",
            0,
            judge,
            dict(
                ctx,
                **{
                    k: r[k]
                    for k in (
                        "brs_components",
                        "brs_score_before",
                        "vulnerabilities",
                        "candidates",
                        "conflicts",
                    )
                },
            ),
        )
        _event(r, "KBC", 0, query, retrieve("C", query))
        nodes = ["Start", "KBB", "Parser", "KBA", "Red", SIM, EST, RISK, "Judge", "KBC"]
        nodes += ["Blue", VERIFY, SIM, EST, RISK, "Retest", "Decision"] * len(r["rounds"])
        _require([e["node"] for e in trace] == [*nodes, "Report", "End"], "缺少成功节点或调用越界")
    for f in r["vulnerabilities"]:
        proof = f["evidence"]
        _event(r, SIM, 0, proof["request"], proof["result"])
        _event(r, EST, 0, proof["exposure_request"], proof["exposure"])
    if r["risk_before"] != NA:
        _event(r, RISK, 0, risk_request(r["brs_components"]), r["risk_before"])
    _require(
        [e["round"] for e in trace if e["node"] == VERIFY] == list(range(1, len(r["rounds"]) + 1)),
        "复测跳轮或超限",
    )
    status = "ok" if r["status"] == "completed" else r["status"]
    number = trace[-3]["round"]
    _event(r, "Report", number, {k: v for k, v in r.items() if k != "trace"}, r["status"], status)
    _event(r, "End", number, r["status"], r["error"], status)


def validate_report(report, *, expected_input=None, normal=None):
    validate("workflow_output", report)
    reconcile(report, expected_input=expected_input, normal=normal)
    _check_trace(report, expected_input)
    return {
        "evidence_completeness_bps": evidence_completeness_bps(report["vulnerabilities"]),
        "brs_score_before": report["brs_score_before"],
        "exposure_reduction_bps": report["exposure_reduction_bps"],
    }
