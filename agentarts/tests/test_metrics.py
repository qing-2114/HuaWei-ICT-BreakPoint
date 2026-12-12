import unittest
from copy import deepcopy

from agentarts.agents.guards import check_role
from agentarts.agents.parser.guard import parse_fixture
from agentarts.contracts.validation import validate
from agentarts.workflow.metrics_validator import (
    WEIGHTS,
    brs,
    digest,
    evidence_completeness_bps,
    reduction,
    validate_report,
)
from agentarts.workflow.offline_runner import SIMULATE, main_input, read, run, tool_stub
from agentarts.workflow.stubs import agent_stub

PARTS = {"exposure": 80, "exploitability": 60, "scope": 50, "confidence": 90}


class MetricTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run(main_input(), components=PARTS)

    def test_brs_weights_and_extremes(self):
        self.assertEqual(brs(PARTS), 71)
        self.assertEqual(self.result["brs_score_before"], 71)
        for field, value in zip(
            ("exposure", "exploitability", "scope", "confidence"), (35, 25, 20, 20), strict=True
        ):
            self.assertEqual(brs({**dict.fromkeys(WEIGHTS, 0), field: 100}), value)
        for n in (0, 0.1, 99.99, 100):
            self.assertEqual(brs(dict.fromkeys(WEIGHTS, n)), n)
        for bad in (-1, 101, None, False, float("nan"), "100"):
            with self.assertRaises(ValueError):
                brs(dict(PARTS, scope=bad))

    def test_brs_missing_or_unverified(self):
        for k in PARTS:
            incomplete = {key: v for key, v in PARTS.items() if key != k}
            self.assertEqual(brs(incomplete), "N/A")
            self.assertEqual(brs(dict(incomplete, **{k: "N/A"})), "N/A")
        self.assertEqual(run(main_input(), components=incomplete)["brs_score_before"], "N/A")
        self.assertEqual(
            run(main_input(), components=PARTS, transport=None)["brs_score_before"], "N/A"
        )
        self.assertEqual(self.result["brs_score_after"], "N/A")

    def test_partial_evidence_never_passes(self):
        seen = []

        def mixed(name, args):
            if name == SIMULATE:
                seen.append(args["exploit_action"])
            return tool_stub(name, args)

        case = main_input()
        case["request"]["raw_rule_text"] += "；每人限用一次"
        report = run(case, components=PARTS, transport=mixed)
        self.assertEqual((report["status"], report["retest_status"]), ("needs_review", "not_run"))
        self.assertEqual(report["brs_score_before"], "N/A")
        self.assertEqual(seen, ["partial_refund"])
        self.assertEqual(len(report["candidates"]), 1)
        self.assertEqual(len(report["vulnerabilities"]), 1)
        self.assertEqual(report["candidates"][0]["missing_evidence_code"], "USER_HISTORY")
        self.assertIsNone(report["candidates"][0][SIMULATE])
        self.assertNotIn("R3", [p["target_rule_id"] for p in report["blue_patches"]])
        self.assertEqual(validate_report(report)["evidence_completeness_bps"], 10000)

    def test_evidence_completeness(self):
        rows = self.result["vulnerabilities"]
        self.assertEqual(evidence_completeness_bps(rows), 10000)
        self.assertEqual(evidence_completeness_bps([]), "N/A")
        for field in ("rule_id", "preconditions", "steps", "evidence"):
            invalid = [deepcopy(rows[0]) for _ in range(5)]
            del invalid[0][field]
            self.assertEqual(evidence_completeness_bps(invalid), 8000)
        for missing in ([], ["  "], ["\u200b"], ["...", "。"]):
            row = deepcopy(rows[0])
            row["evidence"]["result"]["calculation_trace"] = missing
            self.assertEqual(evidence_completeness_bps([row]), 0)
        for item in (None, {}, rows[0]["evidence"], {"status": "verified"}):
            self.assertEqual(evidence_completeness_bps([rows[0], item, item]), 3333)

    def test_exposure_change_bps(self):
        for before, after, expected in [
            (0, 0, "N/A"),
            (0, 30000, "N/A"),
            (30000, 0, 10000),
            (29999, 29999, 0),
            (30000, 29999, 0),
            (30000, 10000, 6667),
            (20000, 19999, 1),
            (20000, 20001, -1),
            (1, 2, -10000),
        ]:
            self.assertEqual(reduction(before, after), expected)
        for bad in (True, -1, 1.0, [], "0", None):
            with self.assertRaises(ValueError):
                reduction(bad, 0)
            with self.assertRaises(ValueError):
                reduction(0, bad)

    def test_zero_loss_full_workflow(self):
        request = main_input()
        request["request"]["business_params"]["budget_cap_cents"] = 0
        result = run(request)
        self.assertEqual(result["max_loss_before_cents"], 0)
        self.assertEqual(result["exposure_reduction_bps"], "N/A")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(
            validate_report(result, expected_input=request)["exposure_reduction_bps"], "N/A"
        )

    def test_disclaimer_seed_and_parameters_required(self):
        for key in ("disclaimer", "random_seed", "simulation_params", "business_params"):
            bad = deepcopy(self.result)
            del bad[key]
            with self.assertRaises(ValueError):
                validate_report(bad)
        unrelated = main_input()
        unrelated["request"]["random_seed"] += 1
        with self.assertRaises(ValueError):
            validate_report(self.result, expected_input=unrelated)
        normal = read("normal_user_review_draft.json")["scenarios"]
        with self.assertRaises(ValueError):
            validate_report(self.result, normal=normal[::-1])

    def test_trace_and_metric_tampering(self):
        for mutate in (
            lambda r: r.update(brs_score_before=70),
            lambda r: r.update(brs_score_after=0),
            lambda r: r.update(source="MCP"),
            lambda r: r.update(exposure_reduction_bps=9900),
            lambda r: r.update(ux_preservation_score=1),
            lambda r: r.update(max_loss_after_cents=100),
            lambda r: r.update(random_seed=1),
            lambda r: r["simulation_params"].update(expected_orders=1),
            lambda r: r["vulnerabilities"][0]["evidence"]["result"].update(merchant_profit_cents=2),
            lambda r: r["vulnerabilities"][0]["steps"].reverse(),
            lambda r: r["trace"][4].update(status="failed"),
            lambda r: r["trace"][4].update(sequence=3),
            lambda r: r["trace"][4].update(rule_version="v8"),
            lambda r: r["trace"][4].update(input_digest="0" * 64),
            lambda r: r["trace"].pop(8),
            lambda r: r["attack_plans"].pop(),
            lambda r: r["blue_patches"].pop(),
        ):
            out = deepcopy(self.result)
            mutate(out)
            out["trace"][-2]["input_digest"] = digest(
                {k: v for k, v in out.items() if k != "trace"}
            )
            with self.subTest(change=mutate), self.assertRaises(ValueError):
                validate_report(out)

    def test_preserve_frozen_request_and_clause_boundaries(self):
        payload = main_input()
        result = run(payload)
        payload["request"]["business_params"]["expected_orders"] = 5
        self.assertEqual(result["business_params"]["expected_orders"], 10000)
        self.assertIn("budget_cap", parse_fixture("活动预算；满300减50")["missing_fields"])

    def test_blue_must_change_actual_clause(self):
        report = self.result
        ctx = {k: report[k] for k in ("scenario_id", "rule_version")}
        inputs = dict(
            **ctx,
            parser=agent_stub("parser", dict(main_input(), knowledge=[])),
            candidates=[],
            vulnerabilities=report["vulnerabilities"],
            knowledge=[],
            retry_count=1,
            previous_patches=report["blue_patches"],
            remaining_attack_paths=["refund"],
        )
        out = dict(
            **ctx, blue_patches=deepcopy(report["blue_patches"])[::-1], investigation_suggestions=[]
        )
        out["blue_patches"][0]["mechanism"] += "已修改"
        with self.assertRaises(ValueError):
            check_role("blue", inputs, out)
        for suffix in ("所有优惠均无效", "停止一切优惠", "全员不得使用优惠"):
            change = agent_stub("blue", inputs)
            change["blue_patches"][0]["after_text"] += suffix
            with self.assertRaises(ValueError):
                check_role("blue", inputs, change)

    def test_attack_requires_evidence_when_completed(self):
        from agentarts.contracts.validation import SCHEMA, loads

        fixture = loads((SCHEMA.parent / "examples/positive.json").read_text(encoding="utf-8"))
        with self.assertRaises(ValueError):
            validate(
                "attack_response", dict(fixture["attack_response"], error=None, status="completed")
            )
        with self.assertRaises(ValueError):
            validate("text", "坏字符\ud800")

    def test_no_sensitive_diagnostic_in_proof(self):
        def contaminated(name, data):
            result = tool_stub(name, data)
            if name == SIMULATE:
                result["calculation_trace"] = ["Authori" + "zation" + " sensitive diagnostic"]
            return result

        out = run(main_input(), transport=contaminated)
        self.assertEqual(out["error"]["code"], "INVALID_MCP_RESPONSE")
        self.assertNotIn("sensitive diagnostic", str(out))

    def test_model_may_not_forge_success_after_failure(self):
        out = run(main_input(), transport=None)
        for k, value in (("status", "completed"), ("retest_status", "passed"), ("retry_count", 2)):
            with self.assertRaises(ValueError):
                validate_report({**out, k: value})
