import json
import unittest
from copy import deepcopy
from pathlib import Path

from agentarts.contracts.validation import (
    loads,
    validate,
    validate_attack_response,
    validate_retest_response,
)
from agentarts.workflow.api import MAX_SAFE_INTEGER, frontend, http_response, project, serialize_bps
from agentarts.workflow.metrics_validator import reduction
from agentarts.workflow.offline_runner import SIMULATE, VERIFY, main_input, run, tool_stub

EXAMPLES = Path(__file__).resolve().parents[1] / "contracts/examples/frontend"


def scenarios():
    def unverified(name, request):
        if name != SIMULATE:
            raise AssertionError("未复现时不得计算敞口")
        return dict(tool_stub(name, request), valid=False)

    def timeout(name, request):
        raise TimeoutError("private diagnostic")

    payload = main_input()
    main = run(payload)
    expensive = deepcopy(payload)
    expensive["request"]["business_params"]["cost_ratio_bps"] = 6400
    return {
        "attack_completed": ("attack", main),
        "retest_completed": ("retest", main),
        "attack_unverified_risk": ("attack", run(payload, transport=unverified)),
        "retest_max_retry_exceeded": ("retest", run(expensive)),
        "attack_mcp_timeout": ("attack", run(payload, transport=timeout)),
    }


def exchange(action, report):
    if action == "attack":
        request = report["request_snapshot"]
    else:
        first = project(report, "attack")
        request = {
            "scenario_id": first["scenario_id"],
            "original_rule_version": first["rule_version"],
            "random_seed": first["random_seed"],
            "patches": [
                {k: row[k] for k in ("target_rule_id", "after_text")}
                for row in first["blue_patches"]
            ],
        }
    validate(action + "_request", request)
    return {"action": action, "request": request, "response": frontend(report, action)}


class FrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports = scenarios()
        cls.cases = {
            path.stem: loads(path.read_text(encoding="utf-8")) for path in EXAMPLES.glob("*.json")
        }

    def test_five_exchanges_replay_contract_and_stay_private(self):
        self.assertEqual(len(self.cases), 5)
        self.assertEqual(self.cases.keys(), self.reports.keys())
        for name, (action, report) in self.reports.items():
            with self.subTest(case=name):
                fixture = self.cases[name]
                self.assertEqual(fixture, exchange(action, report))
                body = fixture["response"]
                self.assertEqual(
                    (body["scenario_id"], body["random_seed"]), ("promo-demo-001", 20261212)
                )
                self.assertIn("模拟估算", body["disclaimer"])
                self.assertIn("trace_ref", body)
                self.assertFalse(
                    {"trace", "request_snapshot", "rounds", "simulations"} & body.keys()
                )
                self.assertNotIn("private diagnostic", json.dumps(body))
                self.assertNotIn('"N/A"', json.dumps(body))
                self.assertEqual(body["source"], report["source"])
                self.assertEqual(body["status"], report["status"])
                self.assertTrue(body["tool_calls"])

    def test_attack_is_frozen_before_future_retest(self):
        attack = project(self.reports["attack_completed"][1], "attack")
        changed = project(self.reports["retest_max_retry_exceeded"][1], "retest")
        with self.assertRaises(ValueError):
            validate_retest_response(changed, attack=attack)
        for key in ("retest_completed", "retest_max_retry_exceeded"):
            report = self.reports[key][1]
            first = project(report, "attack")
            validate_attack_response(first)
            validate_retest_response(project(report, "retest"), attack=first)
            body = frontend(report, "attack")
            self.assertEqual(
                (body["status"], body["rule_version"], body["error"]), ("completed", "v1", None)
            )
            self.assertEqual([p["operation"] for p in body["blue_patches"]], ["recalculate_refund"])
            future = {
                "patch_version",
                "normal_user_scenarios_preserved",
                "ux_preservation_score",
                "verification",
                "retest_status",
                "max_loss_after_cents",
                "retry_count",
                "rounds",
            }
            self.assertFalse(future.intersection(body))
            self.assertNotIn(VERIFY, [call["tool"] for call in body["tool_calls"]])
            self.assertEqual(
                self.cases[key]["request"]["patches"],
                [{"target_rule_id": "R4", "after_text": body["blue_patches"][0]["after_text"]}],
            )

    def test_real_reference_amounts_and_step_binding(self):
        before = self.cases["attack_completed"]["response"]
        after = self.cases["retest_completed"]["response"]
        self.assertEqual(before["source"], "LOCAL_REAL_MCP")
        self.assertEqual(before["candidates"], [])
        self.assertEqual(len(before["vulnerabilities"]), 1)
        row = before["vulnerabilities"][0]
        self.assertEqual(
            (row["rule_id"], row["status"], row["proof"]["tool"]), ("R4", "verified", SIMULATE)
        )
        self.assertEqual(row["proof"]["input"], before["attack_plans"][0][SIMULATE])
        self.assertEqual(row["proof"]["output"]["final_paid_cents"], 26800)
        self.assertEqual(
            before["brs_components_before"],
            {"exposure": 80, "exploitability": 60, "impact": 50, "confidence": 90},
        )
        self.assertEqual(before["brs_score_before"], 71)
        self.assertEqual(before["max_loss_before_cents"], 8764800)
        self.assertEqual(before["hourly_loss_curve_before"][-1], 8764800)
        self.assertEqual(after["original_rule_version"], before["rule_version"])
        self.assertEqual((after["rule_version"], after["retest_status"]), ("v2", "passed"))
        self.assertEqual(after["hourly_loss_curve_after"], [0] * 24)
        self.assertEqual(after["normal_user_scenarios_preserved"], 4)
        self.assertEqual(after["normal_user_scenarios_total"], 5)
        self.assertEqual(after["ux_preservation_score"], 0.8)
        self.assertEqual(after["exposure_reduction_rate"], 1)
        self.assertEqual(after["exposure_reduction_bps"], 10000)
        self.assertEqual(after["simulation_params"]["loss_per_order_cents"], 0)
        self.assertEqual(after["remaining_vulnerabilities"], [])
        self.assertEqual(after["max_loss_after_cents"], 0)
        self.assertIsNone(after["brs_score_after"])

    def test_real_residual_is_distinct_from_exploit_gain(self):
        after = self.cases["retest_max_retry_exceeded"]["response"]
        self.assertEqual(after["source"], "LOCAL_REAL_MCP")
        self.assertEqual(after["business_params"]["cost_ratio_bps"], 6400)
        self.assertEqual((after["status"], after["retest_status"]), ("needs_review", "failed"))
        self.assertEqual(after["error"]["code"], "MAX_RETRY_EXCEEDED")
        self.assertEqual((after["retry_count"], after["rule_version"]), (2, "v3"))
        self.assertEqual(after["post_patch_loss_cents"], 1200)
        self.assertFalse(after["patch_effective"])
        (row,) = after["remaining_vulnerabilities"]
        self.assertEqual((row["status"], row["severity"]), ("verified", "high"))
        self.assertEqual(row["proof"]["output"]["merchant_loss_cents"], 1200)
        self.assertEqual(row["proof"]["output"]["exploit_gain_cents"], 0)
        self.assertTrue(row["proof"]["input"]["refund_policy"]["recalculate_or_claw_back_benefit"])

    def test_faults_never_render_verified_findings(self):
        for name, status, code in (
            ("attack_mcp_timeout", "failed", "MCP_TIMEOUT"),
            ("attack_unverified_risk", "needs_review", "UNVERIFIED_RISK"),
        ):
            body = self.cases[name]["response"]
            self.assertEqual(body["source"], "LOCAL_TEST_HARNESS_ONLY")
            self.assertEqual((body["status"], body["error"]["code"]), (status, code))
            self.assertEqual(body["vulnerabilities"], [])
            self.assertEqual(body["blue_patches"], [])
            self.assertIsNone(body["max_loss_before_cents"])
            self.assertIsNone(body["hourly_loss_curve_before"])
            self.assertIsNone(body["brs_score_before"])
            self.assertEqual([c["status"] for c in body["candidates"]], ["candidate"])
            self.assertIsNone(body["candidates"][0]["proof"])
        tips = self.cases["attack_unverified_risk"]["response"]["unknowns"]
        self.assertTrue(any("R4" in tip and "refund" in tip and "待调查" in tip for tip in tips))

    def test_missing_seed_is_a_422_without_an_invented_seed(self):
        bad = main_input()
        del bad["request"]["random_seed"]
        for payload in (bad, {}, None):
            failed = run(payload)
            for action in ("attack", "retest"):
                code, body = http_response(failed, action)
                self.assertEqual(code, 422)
                self.assertEqual(body, {"detail": failed["error"]})
                self.assertEqual(body["detail"]["code"], "INVALID_INPUT")
                self.assertNotIn("random_seed", body)
                validate("invalid_input_response", body)
                with self.assertRaises(ValueError):
                    validate("invalid_input_response", dict(body, random_seed=0))

    def test_projection_rejects_inconsistent_reports_and_is_detached(self):
        report = self.reports["retest_completed"][1]
        copy = frontend(report, "attack")
        copy["blue_patches"].clear()
        self.assertEqual(len(report["blue_patches"]), 1)
        changed = deepcopy(report)
        changed["verification"]["normal_user_scenarios_preserved"] = 0
        for action in ("attack", "retest"):
            with self.assertRaises(ValueError):
                frontend(changed, action)
        with self.assertRaises(ValueError):
            project(report, "unknown")

    def test_lossless_javascript_basis_points(self):
        self.assertIsNone(serialize_bps("N/A"))
        for value in (-MAX_SAFE_INTEGER, 0, 10000):
            self.assertIs(type(serialize_bps(value)), int)
            self.assertEqual(serialize_bps(value), value)
        for value in (-MAX_SAFE_INTEGER - 1, reduction(1, 10**15)):
            self.assertEqual(serialize_bps(value), str(value))
            self.assertEqual(int(json.loads(json.dumps(serialize_bps(value)))), value)
        with self.assertRaises(ValueError):
            serialize_bps(True)
