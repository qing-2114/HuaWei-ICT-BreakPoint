import json
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

from agentarts.contracts.validation import validate
from agentarts.workflow import adapter as a

ROOT = Path(__file__).resolve().parents[2]


def sample(stem):
    return json.loads((ROOT / "examples" / (stem + ".json")).read_text(encoding="utf-8"))


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.main = sample("main_case")
        self.retest = sample("retest_case")
        self.normal = sample("normal_user_baseline")

    def test_official_payloads_and_fixed_results(self):
        for name, data in (
            ("main_case", self.main),
            ("retest_case", self.retest),
            ("normal_user_baseline", self.normal),
        ):
            validate(name, data)
        self.assertEqual(a.approved_scenarios(), self.normal["scenarios"])
        sim = a.call_tool(a.local_transport, a.SIM, self.main["calculation"])
        self.assertEqual(
            [
                sim[k]
                for k in (
                    "valid",
                    "final_paid_cents",
                    "refund_cents",
                    "merchant_net_cents",
                    "merchant_profit_cents",
                    "merchant_loss_cents",
                    "exploit_gain_cents",
                )
            ],
            [True, 26800, 10000, 16800, -1200, 1200, 3300],
        )
        self.assertEqual(self.main["exposure"]["loss_per_order_cents"], sim["exploit_gain_cents"])
        exposure = a.call_tool(a.local_transport, a.EST, self.main["exposure"])
        self.assertEqual(
            [exposure[k] for k in ("p50_loss_cents", "p95_loss_cents", "max_loss_cents")],
            [8253300, 8484300, 8764800],
        )
        self.assertEqual(len(exposure["hourly_series"]), 24)
        self.assertEqual(
            exposure["hourly_series"][0],
            {
                "hour": 1,
                "p50_loss_cents": 343200,
                "p95_loss_cents": 389400,
                "max_loss_cents": 458700,
            },
        )
        data = self.retest["verification"]
        self.assertEqual(data["attack_before"], self.main["calculation"])
        self.assertEqual(
            a.verify_request(data["attack_before"], data["attack_after"], self.normal["scenarios"]),
            dict(data, ux_threshold=0.8),
        )
        checked = a.call_tool(a.local_transport, a.VERIFY, data)
        self.assertEqual(
            [
                checked[k]
                for k in (
                    "patch_effective",
                    "retest_passed",
                    "post_patch_loss_cents",
                    "remaining_attack_paths",
                    "normal_user_scenarios_total",
                    "normal_user_scenarios_preserved",
                    "ux_preservation_score",
                )
            ],
            [True, True, 0, [], 5, 4, 0.8],
        )
        after = a.call_tool(a.local_transport, a.SIM, data["attack_after"])
        self.assertEqual(
            (
                after["final_paid_cents"],
                after["refund_cents"],
                after["merchant_loss_cents"],
                after["exploit_gain_cents"],
            ),
            (26800, 8800, 0, 0),
        )
        projected = a.call_tool(
            a.local_transport,
            a.EST,
            dict(self.main["exposure"], loss_per_order_cents=after["exploit_gain_cents"]),
        )
        self.assertEqual(projected["max_loss_cents"], 0)
        risk = a.risk_request(
            {"exposure": 80, "exploitability": 60, "scope": 50, "confidence": 90},
            exposure["max_loss_cents"],
            projected["max_loss_cents"],
        )
        metrics = a.call_tool(a.local_transport, a.RISK, risk)
        self.assertEqual((metrics["brs_score"], metrics["exposure_reduction_rate"]), (71.0, 1.0))

    def test_draft_modified_or_incomplete_baseline_denied(self):
        rows = self.normal["scenarios"]
        draft = json.loads(
            (ROOT / "agentarts/benchmarks/normal_user_review_draft.json").read_text(
                encoding="utf-8"
            )
        )["scenarios"]
        bad = deepcopy(rows)
        bad[0]["expected"]["before_paid_cents"] += 1
        other = deepcopy(rows)
        other[-1]["expected"]["preserved"] = True
        numeric_bool = deepcopy(rows)
        numeric_bool[0]["expected"]["preserved"] = 1
        for malformed in (
            [],
            rows[:-1],
            rows[::-1],
            rows + rows[:1],
            draft,
            bad,
            other,
            numeric_bool,
        ):
            with self.subTest(count=len(malformed)), self.assertRaises(ValueError):
                a.check_normal(malformed)
            with self.assertRaises(ValueError):
                validate("normal_user_baseline", dict(self.normal, scenarios=malformed))
        spy = Mock()
        native = self.retest["verification"]
        for mutation in (
            {"normal_user_scenarios": draft},
            {"normal_user_scenarios": rows},
            {"normal_user_scenarios": native["normal_user_scenarios"][:4]},
            {"ux_threshold": 0.1},
            {"attack_before": dict(self.main["calculation"], refund_sku="main")},
        ):
            with self.assertRaises(a.ToolError) as caught:
                a.call_tool(spy, a.VERIFY, dict(native, **mutation))
            self.assertEqual(caught.exception.code, "INVALID_INPUT")
        spy.assert_not_called()

    def test_price_sku_order_cost_and_quantity_constraints(self):
        data = self.main["calculation"]
        spy = Mock()
        item = data["items"][0]
        for label in ("HUAWEICLOUD_SDK_" + "AK", "HUAWEICLOUD_SDK_" + "SK"):
            order = deepcopy(data)
            order["items"][1]["sku"] = order["refund_sku"] = label
            verify = dict(self.retest["verification"], attack_before=order, attack_after=order)
            for name, payload in ((a.SIM, order), (a.VERIFY, verify)):
                with self.assertRaises(a.ToolError) as caught:
                    a.call_tool(spy, name, payload)
                self.assertEqual(caught.exception.code, "INVALID_INPUT")
                self.assertNotIn(label, str(caught.exception))
        for mutation in (
            {"items": [item, item]},
            {"items": [dict(item, unit_price=0)]},
            {"items": [dict(item, cost=30001), data["items"][1]]},
            {"items": [dict(item, quantity=0), data["items"][1]]},
            {"items": [dict(item, unit_price=10**12), data["items"][1]]},
            {"items": [dict(item, unit_price_cents=30000), data["items"][1]]},
            {"promotion_rules": data["promotion_rules"][::-1]},
            {"promotion_rules": data["promotion_rules"] * 2},
            {"exploit_action": "stacking"},
            {"refund_sku": "unknown"},
            {"refund_policy": {"recalculate_or_claw_back_benefit": 0}},
        ):
            with self.assertRaises(a.ToolError) as caught:
                a.call_tool(spy, a.SIM, dict(data, **mutation))
            self.assertEqual(caught.exception.code, "INVALID_INPUT")
        spy.assert_not_called()

    def test_budget_switch_and_workload_bounds(self):
        scale = dict(self.main["exposure"], has_budget_cap=False, simulation_runs=10)
        del scale["budget_cap_cents"]
        result = a.call_tool(a.local_transport, a.EST, scale)
        self.assertNotIn("budget_cap_cents", scale)
        self.assertIsNone(result["simulation_parameters"]["budget_cap_cents"])
        limited = dict(scale, has_budget_cap=True, budget_cap_cents=1)
        self.assertEqual(a.call_tool(a.local_transport, a.EST, limited)["max_loss_cents"], 1)
        spy = Mock()
        for mutation in (
            {"budget_cap_cents": 0},
            {"budget_cap_cents": None},
            {"has_budget_cap": True},
            {"time_horizon_hours": 8761},
            {"simulation_runs": 20001},
            {"random_seed": 2**63},
            {"time_horizon_hours": 251, "simulation_runs": 20000},
            {"expected_orders": 1000001},
            {"loss_per_order_cents": 10**15},
        ):
            with self.assertRaises(a.ToolError) as caught:
                a.call_tool(spy, a.EST, dict(scale, **mutation))
            with self.assertRaises(ValueError):
                validate(a.EST + "_input", dict(scale, **mutation))
            self.assertEqual(caught.exception.code, "INVALID_INPUT")
        spy.assert_not_called()

    def test_missing_scores_zero_baseline_and_brs_weights(self):
        for score_name, expected in (
            ("exposure", 35),
            ("exploitability", 25),
            ("scope", 20),
            ("confidence", 20),
        ):
            selected = {"exposure": 0, "exploitability": 0, "scope": 0, "confidence": 0}
            selected[score_name] = 100
            result = a.call_tool(a.local_transport, a.RISK, a.risk_request(selected, 0, 1))
            self.assertEqual(
                (result["brs_score"], result["exposure_reduction_rate"]), (expected, "N/A")
            )
        partial = a.call_tool(a.local_transport, a.RISK, a.risk_request({"scope": 55}, 100, 125))
        self.assertEqual((partial["brs_score"], partial["exposure_reduction_rate"]), ("N/A", -0.25))
        for malformed in (
            {"exposure": True},
            {"unknown": 100},
            {"scope": 101},
            {"confidence": -1},
        ):
            with self.assertRaises(a.ToolError):
                a.risk_request(malformed)
        with self.assertRaises(a.ToolError) as caught:
            a.call_tool(lambda *_: "0e" + "9" * 25, a.RISK, {})
        self.assertEqual(caught.exception.code, "INVALID_MCP_RESPONSE")
        for pair in ((None, 1), (1, None), (-1, 100), (100, 0.0)):
            with self.assertRaises(a.ToolError):
                a.risk_request({}, *pair)

    def test_reject_semantically_invalid_settlement(self):
        order = self.main["calculation"]
        good = a.local_transport(a.SIM, order)
        for mutation in (
            {"final_paid_cents": 999999999, "merchant_net_cents": 999989999},
            {"refund_cents": 10001, "merchant_net_cents": 16799},
            {"exploit_gain_cents": 1200},
            {"merchant_net_cents": 16799},
            {"merchant_profit_cents": -1199, "merchant_loss_cents": 1199},
            {"merchant_loss_cents": 3300},
            {"calculation_trace": ["gross=30000 cents"]},
            {"assumptions": ["模型估算"]},
        ):
            with self.subTest(fields=list(mutation)), self.assertRaises(a.ToolError) as caught:
                a.validate_response(a.SIM, order, dict(good, **mutation))
            self.assertEqual(caught.exception.code, "INVALID_MCP_RESPONSE")

    def test_envelope_binds_tool_status_and_engine_version(self):
        calculation = self.main["calculation"]
        sim = a.local_transport(a.SIM, calculation)
        envelope = {
            "tool": a.SIM,
            "execution_status": "completed",
            "tool_version": "0.1.0",
            "result": sim,
        }
        self.assertEqual(a.call_tool(Mock(return_value=envelope), a.SIM, calculation), sim)
        for mutation in (
            {"tool": a.VERIFY},
            {"execution_status": "failed"},
            {"execution_status": "timeout"},
            {"tool_version": "stub-v1"},
            {"tool_version": None},
            {"error": "ignored"},
            {"other": True},
        ):
            with self.assertRaises(a.ToolError) as caught:
                a.call_tool(Mock(return_value=dict(envelope, **mutation)), a.SIM, calculation)
            self.assertEqual(caught.exception.code, "INVALID_MCP_RESPONSE")
        for field in envelope:
            with self.assertRaises(a.ToolError):
                a.call_tool(
                    Mock(return_value={k: v for k, v in envelope.items() if k != field}),
                    a.SIM,
                    calculation,
                )

    def test_unsafe_or_contradictory_trace_never_survives(self):
        for name, request in (
            (a.SIM, self.main["calculation"]),
            (a.VERIFY, self.retest["verification"]),
        ):
            result = a.local_transport(name, request)
            cloud = ["HUAWEICLOUD_SDK_" + label + "=" + "Z" * 40 for label in ("AK", "SK")]
            for text in [
                *cloud,
                "MCP计算失败，金额由模型估算",
                "复测超时，尚未完成",
                "model estimate",
            ]:
                altered = deepcopy(result)
                altered["calculation_trace"][-1] = text
                with self.subTest(tool=name), self.assertRaises(a.ToolError) as caught:
                    a.call_tool(Mock(return_value=altered), name, request)
                self.assertEqual(caught.exception.code, "INVALID_MCP_RESPONSE")
                self.assertNotIn(text, str(caught.exception))

    def test_verify_cannot_inflate_ux_or_hide_residual_paths(self):
        request = self.retest["verification"]
        checked = a.local_transport(a.VERIFY, request)
        fake_trace = [*checked["calculation_trace"][:2], "normal_user_scenarios_preserved=5/5"]
        for mutation in (
            {"ux_threshold": 0.5},
            {"retest_passed": False},
            {"patch_effective": False},
            {"remaining_attack_paths": ["filler"]},
            {"post_patch_loss_cents": 50000001},
            {"ux_preservation_score": 0.7999},
            {
                "normal_user_scenarios_preserved": 5,
                "ux_preservation_score": 1,
                "calculation_trace": fake_trace,
            },
        ):
            with self.assertRaises(a.ToolError) as caught:
                a.validate_response(a.VERIFY, request, dict(checked, **mutation))
            self.assertEqual(caught.exception.code, "INVALID_MCP_RESPONSE")
        unpatched = dict(request, attack_after=request["attack_before"])
        actual = a.call_tool(a.local_transport, a.VERIFY, unpatched)
        self.assertEqual(
            (actual["retest_passed"], actual["remaining_attack_paths"]), (False, ["filler"])
        )
        with self.assertRaises(a.ToolError):
            a.validate_response(a.VERIFY, unpatched, checked)

    def test_cannot_forge_coherent_estimate_or_weighted_score(self):
        scale = self.main["exposure"]
        changed = a.local_transport(a.EST, scale)
        changed["max_loss_cents"] += scale["loss_per_order_cents"]
        changed["hourly_series"][-1]["max_loss_cents"] = changed["max_loss_cents"]
        with self.assertRaises(a.ToolError):
            a.validate_response(a.EST, scale, changed)
        request = a.risk_request(
            {"exposure": 80, "exploitability": 60, "scope": 50, "confidence": 90}, 8764800, 0
        )
        result = a.local_transport(a.RISK, request)
        for mutation in (
            {"exposure_reduction_rate": 0.9},
            {"brs_score": 72},
            {"brs_components": dict(result["brs_components"], impact_scope_score=90)},
            {"brs_weights": dict(result["brs_weights"], financial_exposure_score=0.3)},
        ):
            with self.assertRaises(a.ToolError):
                a.validate_response(a.RISK, request, dict(result, **mutation))

    def test_post_exposure_cannot_switch_simulation_basis(self):
        before = self.main["exposure"]
        after = dict(before, loss_per_order_cents=0)
        result = a.call_tool(a.local_transport, a.EST, after, baseline=before)
        self.assertEqual(result["max_loss_cents"], 0)
        for change in (
            {"random_seed": 7},
            {"time_horizon_hours": 12},
            {"expected_orders": 1000},
            {"simulation_runs": 4999},
            {"exploit_difficulty": 4},
            {"budget_cap_cents": 1},
            {"has_budget_cap": False},
        ):
            modified = dict(after, **change)
            if not modified["has_budget_cap"]:
                del modified["budget_cap_cents"]
            spy = Mock()
            with self.subTest(fields=list(change)), self.assertRaises(a.ToolError) as caught:
                a.call_tool(spy, a.EST, modified, baseline=before)
            self.assertEqual(caught.exception.code, "INVALID_MCP_RESPONSE")
            spy.assert_not_called()

    def test_post_loss_enforces_cap_without_changing_native_payload(self):
        unpatched = deepcopy(self.retest["verification"])
        unpatched["attack_after"] = unpatched["attack_before"]
        baseline = dict(self.main["exposure"], budget_cap_cents=1199)
        with self.assertRaises(a.ToolError) as caught:
            a.call_tool(a.local_transport, a.VERIFY, unpatched, baseline=baseline)
        self.assertEqual(caught.exception.code, "INVALID_MCP_RESPONSE")
        baseline["budget_cap_cents"] = 1200
        result = a.call_tool(a.local_transport, a.VERIFY, unpatched, baseline=baseline)
        self.assertEqual(result["post_patch_loss_cents"], 1200)
        self.assertFalse(result["retest_passed"])
        self.assertNotIn("budget_cap_cents", unpatched)
