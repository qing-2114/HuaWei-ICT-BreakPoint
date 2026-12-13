import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT.parent))
    sys.dont_write_bytecode = True

from agentarts.agents.guards import check_role
from agentarts.agents.parser.guard import is_injection
from agentarts.agents.policy import local_agent
from agentarts.contracts.validation import loads, validate
from agentarts.knowledge.search import normalize_cards, retrieve
from agentarts.scripts.safety_scan import sensitive
from agentarts.workflow.adapter import EST as ESTIMATE
from agentarts.workflow.adapter import (
    RISK,
    VERIFY,
    VERSION,
    ToolError,
    approved_scenarios,
    bounded_call,
    call_tool,
    check_normal,
    exposure_request,
    local_transport,
    risk_request,
    simulate_request,
    verify_request,
)
from agentarts.workflow.adapter import SIM as SIMULATE
from agentarts.workflow.metrics_validator import (
    BLOCKED_INPUT,
    ERRORS,
    HARNESS,
    KB_FAILED,
    ROLE_ERROR,
    SOURCE,
    SUCCESS,
    TRACE_PREFIX,
    components,
    curve,
    digest,
    next_version,
    patched_order,
    validate_report,
)
from agentarts.workflow.stubs import (
    PatchActivationFault,
)
from agentarts.workflow.stubs import (
    agent_stub as agent_stub,
)
from agentarts.workflow.stubs import (
    tool_stub as tool_stub,
)

DISCLAIMER = "基于输入参数的模拟估算，不构成真实损失预测。"
NA = "N/A"
_DEFAULT = object()


def read(name):
    return loads((ROOT / "benchmarks" / name).read_text(encoding="utf-8"))


def main_input():
    official = loads((ROOT.parent / "examples/main_case.json").read_text(encoding="utf-8-sig"))
    validate("main_case", official)
    return {
        "scenario_id": official["scenario_id"],
        "rule_version": official["rule_version"],
        "request": read("main_case.json"),
    }


class Stop(Exception):
    def __init__(self, code, message, status="failed"):
        super().__init__(message)
        self.code, self.status = code, status


def _safe(name, value, fallback):
    try:
        validate(name, value)
        if name != "rule_version" and isinstance(value, str) and sensitive(value):
            return fallback
        return deepcopy(value)
    except ValueError:
        return fallback


class _Run:
    def __init__(self, payload, agent, transport, normal, parts, timeout_seconds):
        self.payload = deepcopy(payload)
        self.agent = agent
        real = transport is _DEFAULT or transport is local_transport
        self.transport = local_transport if real else transport
        self.source = SOURCE if real and agent is local_agent else HARNESS
        self.timeout_seconds = timeout_seconds
        self.normal = deepcopy(normal)
        self.parts = deepcopy(parts)
        obj = self.payload if isinstance(self.payload, dict) else {}
        self.ctx = {
            "scenario_id": _safe("key", obj.get("scenario_id"), "local-invalid"),
            "rule_version": _safe("rule_version", obj.get("rule_version"), "v1"),
        }
        self.request = obj.get("request") if isinstance(obj.get("request"), dict) else {}
        self.round = 0
        self.report = dict(
            **self.ctx,
            source=self.source,
            status="failed",
            error=None,
            random_seed=_safe("seed", self.request.get("random_seed"), NA),
            business_params=_safe("business_params", self.request.get("business_params"), NA),
            disclaimer=DISCLAIMER,
            simulation_params=NA,
            trace_ref=TRACE_PREFIX[self.source] + self.ctx["scenario_id"],
            trace=[],
            parsed_rules=[],
            assumptions=[],
            missing_fields=[],
            attack_plans=[],
            candidates=[],
            vulnerabilities=[],
            conflicts=[],
            blue_patches=[],
            investigation_suggestions=[],
            brs_components=components({}),
            brs_basis=NA,
            risk_before=NA,
            request_snapshot=NA,
            baseline_digest=NA,
            simulations=[],
            rounds=[],
            brs_score_before=NA,
            brs_score_after=NA,
            max_loss_before_cents=NA,
            hourly_loss_curve_before=NA,
            patch_version=NA,
            max_loss_after_cents=NA,
            hourly_loss_curve_after=NA,
            exposure_reduction_rate=NA,
            exposure_reduction_bps=NA,
            ux_preservation_score=NA,
            remaining_vulnerabilities=[],
            verification=NA,
            retest_status="not_run",
            retest_summary="未执行复测",
            retry_count=0,
        )

    def log(self, node, inputs, outputs, status="ok"):
        trace = self.report["trace"]
        event = dict(
            **self.ctx,
            sequence=len(trace) + 1,
            node=node,
            round=self.round,
            status=status,
            input_digest=digest(inputs),
            output_digest=digest(outputs),
        )
        validate("trace_event", event)
        trace.append(event)

    def role(self, name, **fields):
        payload = dict(self.ctx, **fields)
        try:
            validate(name + "_input", payload)
            raw = bounded_call(self.agent, name, payload, self.timeout_seconds)
            result = loads(raw) if isinstance(raw, str) else deepcopy(raw)
            check_role(
                name,
                payload,
                result,
                inactive_patch=(
                    name == "retest" and not self.report["rounds"][-1]["patch_applied"]
                ),
            )
        except Exception as exc:
            code = "AGENT_TIMEOUT" if isinstance(exc, TimeoutError) else "INVALID_AGENT_OUTPUT"
            self.log(name.title(), payload, code, "failed")
            raise Stop(code, name + ROLE_ERROR) from exc
        self.log(name.title(), payload, result)
        return result

    def tool(self, name, args, check=None):
        try:
            baseline = (
                self.report["simulation_params"]
                if self.round and name in (VERIFY, ESTIMATE)
                else None
            )
            result = call_tool(
                self.transport, name, args, timeout_seconds=self.timeout_seconds, baseline=baseline
            )
            if check and not check(result):
                raise ToolError("INVALID_MCP_RESPONSE")
        except ToolError as exc:
            state = "needs_review" if exc.code == "MCP_NOT_CONNECTED" else "failed"
            self.log(name, args, exc.code, state)
            raise Stop(exc.code, name + " " + exc.message, state) from exc
        self.log(name, args, result)
        return result

    def kb(self, letter):
        query = self.request["raw_rule_text"] + " " + " ".join(self.report["missing_fields"])
        try:
            cards = normalize_cards(letter, retrieve(letter, query))
        except Exception as exc:
            self.log("KB" + letter, query, "NODE_FAILED", "failed")
            raise Stop("NODE_FAILED", KB_FAILED) from exc
        self.log("KB" + letter, query, cards)
        return cards

    def attack(self, parser, glossary):
        out = self.report
        plans = self.role("red", request=self.request, parser=parser, knowledge=self.kb("A"))[
            "attack_plans"
        ]
        out["attack_plans"] = plans
        out["candidates"] = deepcopy(plans)
        proofs = []
        for plan in plans:
            if plan["missing_evidence_code"] != "READY":
                continue
            request = simulate_request(plan)
            result = self.tool(SIMULATE, request)
            out["simulations"].append({"plan_id": plan["plan_id"], "result": result})
            if not (
                result["valid"]
                and result["exploit_gain_cents"]
                and result["merchant_loss_cents"]
                and plan["strategy"] == "partial_refund"
            ):
                continue
            scale = exposure_request(plan, result)
            exposure = self.tool(ESTIMATE, scale)
            proofs.append(
                {
                    "plan_id": plan["plan_id"],
                    "rule_id": plan["rule_id"],
                    "source": self.source,
                    "tool_version": VERSION,
                    "execution_status": "completed",
                    "tool": SIMULATE,
                    "request": request,
                    "result": result,
                    "exposure_request": scale,
                    "exposure": exposure,
                    "request_digest": digest(request),
                    "result_digest": digest(result),
                    "exposure_request_digest": digest(scale),
                    "exposure_digest": digest(exposure),
                }
            )
        metrics = NA
        if proofs and len(proofs) == len(plans):
            metrics = self.tool(RISK, risk_request(self.parts))
        judge = self.role(
            "judge",
            parser=parser,
            request=self.request,
            source=self.source,
            attack_plans=plans,
            mcp_proofs=proofs,
            knowledge=glossary,
            brs_components=self.parts,
        )
        if metrics != NA and judge["brs_score_before"] != metrics["brs_score"]:
            raise Stop("INVALID_MCP_RESPONSE", ERRORS["INVALID_MCP_RESPONSE"])
        out.update(judge, risk_before=metrics)
        if judge["conflicts"]:
            raise Stop("EVIDENCE_CONFLICT", ERRORS["EVIDENCE_CONFLICT"], "needs_review")
        if proofs:
            worst = max(proofs, key=lambda p: p["exposure"]["max_loss_cents"])
            out.update(
                simulation_params=worst["exposure_request"],
                max_loss_before_cents=worst["exposure"]["max_loss_cents"],
                hourly_loss_curve_before=curve(worst["exposure"]),
            )
        return plans

    def repair(self, parser, plans):
        out = self.report
        cards = self.kb("C")
        for attempt in range(2):
            self.round = attempt + 1
            out["retry_count"] = attempt
            previous, remaining = out["blue_patches"], out["remaining_vulnerabilities"]
            out.update(
                verification=NA,
                ux_preservation_score=NA,
                max_loss_after_cents=NA,
                hourly_loss_curve_after=NA,
                exposure_reduction_bps=NA,
                exposure_reduction_rate=NA,
                remaining_vulnerabilities=[],
            )
            blue = self.role(
                "blue",
                parser=parser,
                vulnerabilities=out["vulnerabilities"],
                candidates=out["candidates"],
                knowledge=cards,
                retry_count=attempt,
                previous_patches=previous,
                remaining_attack_paths=remaining,
            )
            out.update(blue)
            if out["candidates"] or len(plans) != 1 or not out["vulnerabilities"]:
                raise Stop("UNVERIFIED_RISK", ERRORS["UNVERIFIED_RISK"], "needs_review")
            version = next_version(out["rule_version"], self.round)
            out.update(
                patch_version=version, retest_status="failed", retest_summary="本轮复测未通过"
            )
            active = blue["blue_patches"][0]["operation"] != "retain_refund" and not (
                isinstance(self.transport, PatchActivationFault)
                and self.round in self.transport.rounds
            )
            snap = {
                "patch_version": version,
                "patch_applied": active,
                "blue": blue,
                "verification": NA,
                "simulation": NA,
                "exposure": NA,
                "metrics": NA,
                "verdict": NA,
            }
            out["rounds"].append(snap)
            plan = plans[0]
            before = plan[SIMULATE]
            after = patched_order(plan, blue["blue_patches"]) if active else before
            args = verify_request(before, after, self.normal)
            scale = out["simulation_params"]
            vx = snap["verification"] = self.tool(
                VERIFY,
                args,
                lambda v, s=scale: (
                    not s["has_budget_cap"] or v["post_patch_loss_cents"] <= s["budget_cap_cents"]
                ),
            )
            sim = snap["simulation"] = self.tool(
                SIMULATE,
                after,
                lambda s, cur=vx: (
                    s["valid"] and s["merchant_loss_cents"] == cur["post_patch_loss_cents"]
                ),
            )
            post = dict(scale, loss_per_order_cents=sim["exploit_gain_cents"])
            exp = snap["exposure"] = self.tool(ESTIMATE, post)
            maximum = exp["max_loss_cents"]
            risk = snap["metrics"] = self.tool(
                RISK, risk_request({}, out["max_loss_before_cents"], maximum)
            )
            verdict = snap["verdict"] = self.role(
                "retest",
                retry_count=attempt,
                patch_version=version,
                attack_after=after,
                max_loss_before_cents=out["max_loss_before_cents"],
                max_loss_after_cents=maximum,
                verification=vx,
            )
            out.update(
                verification=vx,
                remaining_vulnerabilities=(
                    [plan["plan_id"]] if vx["remaining_attack_paths"] else []
                ),
                ux_preservation_score=vx["ux_preservation_score"],
                max_loss_after_cents=maximum,
                hourly_loss_curve_after=curve(exp),
                brs_score_after=risk["brs_score"],
                exposure_reduction_rate=risk["exposure_reduction_rate"],
                exposure_reduction_bps=verdict["exposure_reduction_bps"],
            )
            self.log(
                "Decision",
                verdict,
                verdict["decision"],
                "needs_review" if verdict["decision"] == "needs_review" else "ok",
            )
            if verdict["decision"] == "passed":
                out.update(
                    status="completed", retest_status="passed", retest_summary=SUCCESS[self.source]
                )
                return
            if verdict["reason"] == "UX_REGRESSION_FAILED":
                raise Stop("UX_REGRESSION_FAILED", ERRORS["UX_REGRESSION_FAILED"], "needs_review")
            if verdict["decision"] != "retry":
                break
        out["retry_count"] = 2
        raise Stop("MAX_RETRY_EXCEEDED", ERRORS["MAX_RETRY_EXCEEDED"], "needs_review")

    def execute(self):
        out = self.report
        try:
            validate("workflow_input", self.payload)
            if any(self.ctx[k] != self.payload[k] for k in self.ctx):
                raise ValueError("标识符不可用")
            basis = "provided"
            if self.parts is None:
                basis = "demo" if self.request == read("main_case.json") else NA
                self.parts = read("demo_brs.json") if basis == "demo" else {}
            self.parts = components(self.parts)
            if (
                type(self.timeout_seconds) not in (int, float)
                or not 0 < self.timeout_seconds <= 300
            ):
                raise ValueError("等待时间无效")
            next_version(self.ctx["rule_version"], 2)
            if self.normal is None:
                self.normal = approved_scenarios()
            check_normal(self.normal)
            out.update(baseline_digest=digest(self.normal), brs_basis=basis)
            self.log("Start", self.payload, self.ctx)
        except (ValueError, TypeError, OverflowError, OSError) as exc:
            self.log("Start", "invalid", "INVALID_INPUT", "failed")
            raise Stop("INVALID_INPUT", ERRORS["INVALID_INPUT"]) from exc
        text = self.request["raw_rule_text"]
        if sensitive(text) or is_injection(text):
            self.log("Parser", self.payload, "NO_PROMO_RULE", "failed")
            raise Stop("NO_PROMO_RULE", BLOCKED_INPUT)
        glossary = self.kb("B")
        parser = self.role("parser", request=self.request, knowledge=glossary)
        if parser["reason"] != "OK":
            raise Stop("NO_PROMO_RULE", ERRORS["NO_PROMO_RULE"])
        out["request_snapshot"] = self.request
        for k in ("parsed_rules", "missing_fields", "assumptions"):
            out[k] = parser[k]
        plans = self.attack(parser, glossary)
        self.repair(parser, plans)

    def finish(self):
        out = self.report
        try:
            self.execute()
        except Stop as stop:
            out.update(
                status=stop.status,
                error={"code": stop.code, "message": str(stop)},
                retest_summary=str(stop),
            )
        except Exception:
            out.update(
                status="failed",
                error={"code": "NODE_FAILED", "message": ERRORS["NODE_FAILED"]},
                retest_status="failed" if self.round else "not_run",
                retest_summary=ERRORS["NODE_FAILED"],
            )
        status = "ok" if out["status"] == "completed" else out["status"]
        self.log("Report", {k: v for k, v in out.items() if k != "trace"}, out["status"], status)
        self.log("End", out["status"], out["error"], status)
        valid_start = out["trace"][0]["status"] == "ok"
        validate_report(
            out,
            expected_input=self.payload if valid_start else None,
            normal=self.normal if valid_start else None,
        )
        return deepcopy(out)


def run(
    payload,
    *,
    agent=local_agent,
    transport=_DEFAULT,
    normal=None,
    components=None,
    timeout_seconds=5,
):
    from agentarts.workflow.coverage import audit, extended

    if (
        extended(payload)
        and agent is local_agent
        and transport in (_DEFAULT, local_transport)
        and normal is None
    ):
        return audit(deepcopy(payload))
    return _Run(payload, agent, transport, normal, components, timeout_seconds).finish()


def run_retest_case(case, baseline):
    validate("retest_case", case)
    validate("normal_user_baseline", baseline)
    check_normal(baseline["scenarios"])
    result = call_tool(local_transport, VERIFY, case["verification"])
    return {
        "scenario_id": case["scenario_id"],
        "original_rule_version": case["original_rule_version"],
        "patched_rule_version": case["patched_rule_version"],
        "source": SOURCE,
        "status": "completed" if result["retest_passed"] else "needs_review",
        "result": result,
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--input", type=Path, help="workflow_input JSON，默认使用主案例")
    mode.add_argument("--retest-case", type=Path, help="清的原生复测请求，直接使用正式基准")
    cli.add_argument("--disconnected", action="store_true", help="演练工具未连接")
    args = cli.parse_args()
    if args.retest_case:
        if args.disconnected:
            cli.error("原生复测需要本地引擎")
        try:
            case = loads(args.retest_case.read_text(encoding="utf-8-sig"))
            baseline = loads(
                (ROOT.parent / "examples/normal_user_baseline.json").read_text(encoding="utf-8-sig")
            )
            checked = run_retest_case(case, baseline)
        except (ValueError, OSError):
            cli.error("复测输入或正式基准无效")
        print(json.dumps(checked, ensure_ascii=False, indent=2))
        sys.exit(0 if checked["status"] == "completed" else 1)
    try:
        data = loads(args.input.read_text(encoding="utf-8")) if args.input else main_input()
    except (ValueError, OSError):
        data = None
    report = run(data, transport=None if args.disconnected else _DEFAULT)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    sys.exit(0 if report["status"] == "completed" else 1)
