import ast
import inspect
import json
import unittest
from copy import deepcopy
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

from agentarts.contracts.validation import validate
from agentarts.workflow import adapter as a

EXAMPLES = json.loads((Path(a.__file__).parent / a.BINDING["examples"]).read_text(encoding="utf-8"))
OFFICIAL = Path(__file__).resolve().parents[2] / "examples"
MAIN = json.loads((OFFICIAL / "main_case.json").read_text(encoding="utf-8"))
BASELINE = json.loads((OFFICIAL / "normal_user_baseline.json").read_text(encoding="utf-8"))
RETEST = json.loads((OFFICIAL / "retest_case.json").read_text(encoding="utf-8"))


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.plan = deepcopy(EXAMPLES["red_output"]["attack_plans"][0])
        self.verify = deepcopy(EXAMPLES[a.VERIFY + "_input"])

    def error(self, code, function, *args, **kwargs):
        with self.assertRaises(a.ToolError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(caught.exception.message, a.BINDING["errors"][code])
        self.assertNotIn("private diagnostic", str(caught.exception))

    def test_builders_and_round_trips(self):
        req = self.verify
        self.assertEqual(req, dict(RETEST["verification"], ux_threshold=0.8))
        self.assertEqual(EXAMPLES[a.SIM + "_input"], MAIN["calculation"])
        self.assertEqual(EXAMPLES[a.EST + "_input"], MAIN["exposure"])
        risk = EXAMPLES[a.RISK + "_input"]
        parts = {key: risk[value] for key, value in a.SCORES.items() if value in risk}
        built = {
            a.SIM: a.simulate_request(self.plan),
            a.EST: a.exposure_request(self.plan, EXAMPLES[a.SIM + "_output"]),
            a.VERIFY: a.verify_request(
                req["attack_before"], req["attack_after"], BASELINE["scenarios"]
            ),
            a.RISK: a.risk_request(
                parts, risk.get("loss_before_cents"), risk.get("loss_after_cents")
            ),
        }
        self.assertEqual(built.keys(), a.BINDING["tools"].keys())
        for code in a.BINDING["errors"]:
            validate("error_code", code)
        for name, spec in a.BINDING["tools"].items():
            self.assertTrue(callable(getattr(a, spec["builder"])))
            self.assertEqual(built[name], EXAMPLES[spec["input"]])
            expected = EXAMPLES[spec["output"]]
            for payload in (expected, json.dumps(expected)):
                stub = Mock(return_value=payload)
                result = a.call_tool(stub, name, built[name])
                stub.assert_called_once_with(name, built[name])
                self.assertEqual(result, expected)
                self.assertIsNot(result, payload)

    def test_loss_origin_and_signed_profit(self):
        for cents in (0, 29999, 30000):
            request = self.plan[a.SIM]
            request.update(
                items=[
                    {"sku": "main", "unit_price": 60000, "quantity": 1, "cost": 60000 - 2 * cents},
                    {"sku": "filler", "unit_price": 60000, "quantity": 1, "cost": 0},
                ],
                promotion_rules=[
                    {
                        "rule_id": "R1",
                        "type": "threshold_off",
                        "threshold": 1,
                        "discount": 2 * cents + 1,
                    }
                ],
            )
            result = a.call_tool(a.local_transport, a.SIM, request)
            self.assertEqual(
                (
                    result["exploit_gain_cents"],
                    result["merchant_profit_cents"],
                    result["merchant_loss_cents"],
                ),
                (cents, -1, 1),
            )
            self.assertEqual(a.exposure_request(self.plan, result)["loss_per_order_cents"], cents)
        self.error("INVALID_INPUT", a.exposure_request, self.plan, dict(result, valid=False))
        self.error(
            "INVALID_MCP_RESPONSE",
            a.exposure_request,
            self.plan,
            dict(result, exploit_gain_cents=1.2),
        )
        self.plan[a.EST]["loss_per_order_cents"] = 0
        self.error("INVALID_INPUT", a.exposure_request, self.plan, result)

    def test_invalid_requests_never_dispatch(self):
        req = self.verify
        stub = Mock()
        for data in (
            dict(req, random_seed=0),
            dict(req, patch_version="v1"),
            dict(req, patches=[]),
            dict(req, original_plans=[self.plan, self.plan]),
            dict(req, normal_user_scenarios=[]),
            dict(req, scenario_id=""),
        ):
            self.error("INVALID_INPUT", a.call_tool, stub, a.VERIFY, data)
        req["normal_user_scenarios"][0]["returned_cents"] = 999999
        self.error("INVALID_INPUT", a.call_tool, stub, a.VERIFY, req)
        self.error("INVALID_INPUT", a.call_tool, stub, "unknown", req)
        self.plan[a.SIM]["refund_sku"] = "missing"
        self.error("INVALID_INPUT", a.simulate_request, self.plan)
        self.error("INVALID_INPUT", a.call_tool, stub, a.SIM, self.plan[a.SIM])
        stub.assert_not_called()

    def test_transport_and_malformed_responses(self):
        req = a.simulate_request(self.plan)
        self.error("MCP_NOT_CONNECTED", a.call_tool, None, a.SIM, req)
        for err, code in (
            (TimeoutError, "MCP_TIMEOUT"),
            (PermissionError, "MCP_AUTH_ERROR"),
            (ConnectionError, "MCP_NOT_CONNECTED"),
            (RuntimeError, "NODE_FAILED"),
        ):
            stub = Mock(side_effect=err("private diagnostic"))
            self.error(code, a.call_tool, stub, a.SIM, req)
            stub.assert_called_once()
        good = EXAMPLES[a.SIM + "_output"]
        for bad in (
            None,
            "",
            "{}",
            [],
            "null",
            "~json~",
            '{"a":1,"a":2}',
            dict(good, final_paid_cents=-1),
            dict(good, merchant_net_cents=1),
            dict(good, refund_cents=0.0),
            dict(good, calculation_trace=[]),
            dict(good, unexpected="extra"),
        ):
            self.error("INVALID_MCP_RESPONSE", a.call_tool, Mock(return_value=bad), a.SIM, req)

    def test_slow_transport_expires(self):
        release = Event()
        try:
            self.error(
                "MCP_TIMEOUT",
                a.call_tool,
                lambda *args: release.wait(2),
                a.SIM,
                a.simulate_request(self.plan),
                timeout_seconds=0.01,
            )
        finally:
            release.set()

    def test_exposure_consistency(self):
        req = EXAMPLES[a.EST + "_input"]
        good = EXAMPLES[a.EST + "_output"]
        curve = good["hourly_series"]
        for mutation in (
            {"p50_loss_cents": good["p95_loss_cents"] + 1},
            {"p95_loss_cents": good["max_loss_cents"] + 1},
            {"max_loss_cents": req["budget_cap_cents"] + 1},
            {"simulation_parameters": dict(good["simulation_parameters"], random_seed=0)},
            {"disclaimer": "预测"},
            {"estimate_type": "预测"},
            {"hourly_series": curve[1:]},
            {"hourly_series": curve[::-1]},
            {"hourly_series": [*curve[:-1], dict(curve[-1], max_loss_cents=0)]},
        ):
            self.error(
                "INVALID_MCP_RESPONSE",
                a.call_tool,
                Mock(return_value=dict(good, **mutation)),
                a.EST,
                req,
            )

        def replace_seed(name, payload):
            payload["random_seed"] = 0
            return dict(good, simulation_parameters=dict(good["simulation_parameters"], **payload))

        seed = req["random_seed"]
        self.error("INVALID_MCP_RESPONSE", a.call_tool, replace_seed, a.EST, req)
        self.assertEqual(seed, req["random_seed"])

    def test_ux_counts_and_path_binding(self):
        good = EXAMPLES[a.VERIFY + "_output"]
        for mutation in (
            {"normal_user_scenarios_preserved": 6},
            {"normal_user_scenarios_total": 0},
            {"normal_user_scenarios_total": 6, "normal_user_scenarios_preserved": 6},
            {"remaining_attack_paths": ["other"]},
            {"ux_preservation_score": 0.79},
        ):
            self.error(
                "INVALID_MCP_RESPONSE",
                a.call_tool,
                Mock(return_value=dict(good, **mutation)),
                a.VERIFY,
                self.verify,
            )
        residual = dict(
            good,
            normal_user_scenarios_preserved=4,
            ux_preservation_score=0.8,
            patch_effective=False,
            retest_passed=False,
            post_patch_loss_cents=1200,
            remaining_attack_paths=["filler"],
            calculation_trace=[
                "pre_patch_exploit_gain=3300 cents",
                "post_patch_merchant_loss=1200 cents",
                "normal_user_scenarios_preserved=4/5",
            ],
        )
        self.error(
            "INVALID_MCP_RESPONSE", a.call_tool, Mock(return_value=residual), a.VERIFY, self.verify
        )
        inactive = dict(self.verify, attack_after=self.verify["attack_before"])
        self.assertEqual(a.call_tool(Mock(return_value=residual), a.VERIFY, inactive), residual)

    def test_non_refund_never_pays_even_when_net_is_consistent(self):
        order = dict(MAIN["calculation"], exploit_action="stacking")
        base = {
            "final_paid_cents": 26800,
            "refund_cents": 0,
            "merchant_net_cents": 26800,
            "merchant_profit_cents": 3800,
            "merchant_loss_cents": 0,
            "exploit_gain_cents": 0,
        }
        a.validate_order_amounts(order, base)
        forged = dict(base, refund_cents=99, merchant_net_cents=26701, merchant_profit_cents=3701)
        self.error("INVALID_MCP_RESPONSE", a.validate_order_amounts, order, forged)
        spy = Mock(return_value=forged)
        self.error("INVALID_INPUT", a.call_tool, spy, a.SIM, order)
        spy.assert_not_called()
        with patch.object(a, "validate_order_amounts", wraps=a.validate_order_amounts) as guard:
            request = MAIN["calculation"]
            result = a.call_tool(a.local_transport, a.SIM, request)
            guard.assert_called_once_with(request, result)

    def test_m2_removing_refund_guard_breaks_business_invariant(self):
        tree = ast.parse(inspect.getsource(a.validate_order_amounts))
        body = tree.body[0].body
        checks = [
            node
            for node in body
            if isinstance(node, ast.Expr)
            and any(
                isinstance(part, ast.Constant) and part.value == "exploit_action"
                for part in ast.walk(node)
            )
        ]
        self.assertEqual(len(checks), 1, "M2 mutation did not select exactly one check")
        body.remove(checks[0])
        namespace = dict(vars(a))
        exec(compile(tree, "<M2>", "exec"), namespace)
        method = "test_non_refund_never_pays_even_when_net_is_consistent"
        with patch.object(a, "validate_order_amounts", namespace["validate_order_amounts"]):
            result = type(self)(method).run()
        self.assertEqual(result.testsRun, 1)
        self.assertFalse(result.wasSuccessful())
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.failures), 1)
        self.assertIn("ToolError not raised", result.failures[0][1])
