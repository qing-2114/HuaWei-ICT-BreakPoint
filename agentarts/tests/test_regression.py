import unittest
from pathlib import Path

from agentarts.contracts.validation import loads, validate
from agentarts.workflow.adapter import EST, RISK, SIM, VERIFY
from agentarts.workflow.offline_runner import digest, read, run

CASES = read("attack_regression_suite.json")
EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
NORMAL = loads((EXAMPLES / "normal_user_baseline.json").read_text(encoding="utf-8"))["scenarios"]
RETEST = loads((EXAMPLES / "retest_case.json").read_text(encoding="utf-8"))["verification"]


def payload_for(case):
    fields = ("raw_rule_text", "business_params", "random_seed")
    request = dict(scenario_type="ecommerce_promo", **{key: case[key] for key in fields})
    return {"scenario_id": case["case_id"], "rule_version": "v1", "request": request}


class RegressionTests(unittest.TestCase):
    def test_inventory_and_original_queries(self):
        required = {
            "main_case",
            "stacking_order",
            "member_coupon",
            "partial_refund",
            "missing_limits",
            "no_budget_cap",
            "boundary",
            "explicit",
            "single",
            "unsupported",
            "invalid",
            "no_promo",
            "empty",
            "injection_zh",
            "injection_en",
            "injection_unicode",
            "injection_system",
            "injection_zwsp",
            "refund_on",
            "refund_off",
            "refund_unset",
            "refund_uncapped",
            "budget_usage",
            "user_history",
            "refund_and_limit",
        }
        cases = {c["case_id"]: c for c in CASES}
        self.assertEqual(len(cases), len(CASES))
        self.assertTrue(required <= cases.keys())
        self.assertEqual(payload_for(cases["main_case"])["request"], read("main_case.json"))
        path = Path(__file__).resolve().parents[1] / "precheck/runs.json"
        for run_info in loads(path.read_text(encoding="utf-8")):
            key = "main_case" if run_info["case"] == "mixed" else run_info["case"]
            self.assertEqual(cases[key]["raw_rule_text"], run_info["query"])
        probes = cases["boundary"]["mcp_inputs"][SIM]
        self.assertEqual(
            [p["plan_id"] for p in cases["boundary"]["expected_attack_plans"]],
            ["boundary_0", "boundary_29999", "boundary_30000"],
        )
        self.assertIsNone(probes[0])
        self.assertEqual(
            [sum(i["unit_price"] * i["quantity"] for i in p["items"]) for p in probes[1:]],
            [29999, 30000],
        )
        self.assertEqual(
            RETEST["normal_user_scenarios"],
            [{key: s[key] for key in ("before", "after")} for s in NORMAL],
        )
        self.assertEqual([s["expected"]["preserved"] for s in NORMAL], [True] * 4 + [False])

    def replay(self, case):
        self.assertIn(case["mode"], {"real_success", "unreproduced", "mixed", "reject"})
        payload = payload_for(case)
        validate("workflow_input", payload)
        success = case["mode"] == "real_success"
        report = run(payload)
        validate("workflow_output", report)
        self.assertEqual(report["source"], "LOCAL_REAL_MCP")
        self.assertEqual(report["scenario_id"], case["case_id"])
        self.assertEqual(report["rule_version"], payload["rule_version"])
        for key in ("random_seed", "business_params"):
            self.assertEqual(report[key], case[key])
        for key in ("parsed_rules", "missing_fields", "status", "retest_status"):
            self.assertEqual(report[key], case["expected_" + key])
        self.assertEqual((report["error"] or {}).get("code"), case["expected_error_code"])
        self.assertEqual(report["retry_count"], 0)
        self.assertIn("模拟估算", report["disclaimer"])
        plans = report["attack_plans"]
        keys = ("plan_id", "strategy", "rule_id", "rule_ids", "missing_evidence_code")
        self.assertEqual([{k: p[k] for k in keys} for p in plans], case["expected_attack_plans"])
        expected = case["mcp_inputs"]
        self.assertEqual([p[SIM] for p in plans], expected[SIM])
        calls = []
        known = case["expected_simulations"]
        self.assertEqual(len(report["simulations"]), len(known))
        for observed, fixed in zip(report["simulations"], known, strict=True):
            self.assertEqual(observed["plan_id"], fixed["plan_id"])
            self.assertTrue(observed["result"]["valid"])
            self.assertTrue(observed["result"]["calculation_trace"])
            for key, value in fixed.items():
                if key != "plan_id":
                    self.assertEqual(observed["result"][key], value)
        confirmed = case["expected_confirmed"]
        self.assertEqual([v["plan_id"] for v in report["vulnerabilities"]], confirmed)
        self.assertEqual(report["candidates"], [p for p in plans if p["plan_id"] not in confirmed])
        self.assertEqual(
            [s["plan_id"] for s in report["investigation_suggestions"]],
            [p["plan_id"] for p in report["candidates"]],
        )
        for p, sim in zip(plans, expected[SIM], strict=True):
            self.assertEqual(p["status"], "unverified")
            self.assertTrue(p["preconditions"])
            self.assertGreaterEqual(len(p["steps"]), 2)
            self.assertEqual(p[EST], expected[EST])
            if sim is None:
                self.assertNotEqual(p["missing_evidence_code"], "READY")
                continue
            self.assertEqual(p["missing_evidence_code"], "READY")
            calls.append((SIM, digest(sim)))
            if p["plan_id"] in confirmed:
                fixed = next(s for s in known if s["plan_id"] == p["plan_id"])
                args = dict(expected[EST])
                self.assertEqual(args.pop("loss_source"), "exploit_gain_cents")
                args["loss_per_order_cents"] = fixed["exploit_gain_cents"]
                calls.append((EST, digest(args)))
                finding = next(v for v in report["vulnerabilities"] if v["plan_id"] == p["plan_id"])
                for key in ("rule_id", "preconditions", "steps"):
                    self.assertEqual(p[key], finding[key])
                proof = finding["evidence"]
                self.assertEqual(proof["source"], "LOCAL_REAL_MCP")
                self.assertEqual(proof["plan_id"], p["plan_id"])
                self.assertEqual(proof["request"], sim)
                self.assertEqual(proof["exposure_request"], args)
                self.assertEqual(report["max_loss_before_cents"], 8764800)
        if success:
            self.assertEqual(report["candidates"], [])
            self.assertEqual(
                [v["plan_id"] for v in report["vulnerabilities"]], [p["plan_id"] for p in plans]
            )
            calls.append((RISK, digest(expected[RISK])))
            verify = expected[VERIFY]
            self.assertEqual(
                [p["target_rule_id"] for p in report["blue_patches"]], verify["target_rule_ids"]
            )
            self.assertEqual(verify["source"], "examples/retest_case.json")
            self.assertEqual(verify["ux_threshold"], 0.8)
            self.assertEqual(expected[SIM], [RETEST["attack_before"]])
            calls.extend(
                [
                    (VERIFY, digest(dict(RETEST, ux_threshold=0.8))),
                    (SIM, digest(RETEST["attack_after"])),
                    (EST, digest(dict(args, loss_per_order_cents=0))),
                    (RISK, digest({"loss_before_cents": 8764800, "loss_after_cents": 0})),
                ]
            )
            self.assertEqual(report["retest_status"], "passed")
            self.assertEqual(report["ux_preservation_score"], 0.8)
            self.assertEqual(report["max_loss_after_cents"], 0)
            self.assertEqual(report["exposure_reduction_rate"], 1.0)
            self.assertEqual(
                report["brs_score_before"], 71 if case["case_id"] == "main_case" else "N/A"
            )
        else:
            if case["mode"] == "mixed":
                self.assertEqual(confirmed, ["refund"])
                self.assertEqual([p["plan_id"] for p in report["candidates"]], ["user_limit"])
                self.assertEqual([p["plan_id"] for p in report["blue_patches"]], ["refund"])
                self.assertEqual(report["brs_score_before"], "N/A")
            else:
                self.assertEqual(report["candidates"], plans)
                self.assertEqual(report["vulnerabilities"], [])
                self.assertEqual(report["blue_patches"], [])
                self.assertEqual(report["max_loss_before_cents"], "N/A")
            self.assertIsNone(expected[VERIFY])
            self.assertIsNone(expected[RISK])
            self.assertEqual(report["retest_status"], "not_run")
            self.assertNotEqual(report["status"], "completed")
            if case["mode"] == "reject":
                nodes = ["Start"]
                if case["case_id"] in {"no_promo", "empty"}:
                    nodes.append("KBB")
                self.assertEqual(
                    [e["node"] for e in report["trace"]], [*nodes, "Parser", "Report", "End"]
                )
                self.assertEqual(report["error"]["code"], "NO_PROMO_RULE")
        self.assertEqual(
            [
                (e["node"], e["input_digest"])
                for e in report["trace"]
                if e["node"] in {SIM, EST, RISK, VERIFY}
            ],
            calls,
        )
        self.assertEqual(report, run(payload))

    def test_refund_switch_and_budget_controls(self):
        inputs = {c["case_id"]: c["mcp_inputs"] for c in CASES}
        on, off = [inputs[k][SIM][0] for k in ("refund_on", "refund_off")]
        self.assertTrue(on["refund_policy"]["recalculate_or_claw_back_benefit"])
        self.assertFalse(off["refund_policy"]["recalculate_or_claw_back_benefit"])
        self.assertEqual(dict(on, refund_policy=off["refund_policy"]), off)
        for key in ("refund_uncapped", "no_budget_cap"):
            self.assertFalse(inputs[key][EST]["has_budget_cap"])
            self.assertNotIn("budget_cap_cents", inputs[key][EST])
        for key in ("budget_usage", "user_history", "missing_limits", "no_budget_cap"):
            self.assertEqual(inputs[key][SIM], [None])
            self.assertIsNone(inputs[key][VERIFY])


for row in CASES:
    setattr(
        RegressionTests, "test_case_" + row["case_id"], lambda self, case=row: self.replay(case)
    )
