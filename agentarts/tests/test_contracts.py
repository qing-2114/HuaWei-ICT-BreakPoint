import unittest
from copy import deepcopy

from agentarts.contracts.validation import SCHEMA, check_schema, loads, validate


def examples(name):
    return loads((SCHEMA.parent / "examples" / (name + ".json")).read_text(encoding="utf-8"))


class ContractTests(unittest.TestCase):
    def test_definitions_and_examples(self):
        check_schema(loads(SCHEMA.read_text(encoding="utf-8")))
        samples = examples("positive")
        expected = {
            role + "_" + end
            for role in (
                "parser",
                "red",
                "judge",
                "blue",
                "retest",
                "workflow",
                "simulate_promo_exploit",
                "estimate_financial_exposure",
                "verify_rule_patch",
                "calculate_risk_metrics",
            )
            for end in ("input", "output")
        }
        expected.update(
            action + "_" + end for action in ("attack", "retest") for end in ("request", "response")
        )
        expected.update(("main_case", "normal_user_baseline", "retest_case"))
        self.assertEqual(set(samples), expected)
        for name, value in samples.items():
            with self.subTest(name=name):
                validate(name, value)

    def test_counterexamples(self):
        cases = examples("negative")
        self.assertGreaterEqual(len(cases), 15)
        for case in cases:
            with self.subTest(path=case["path"]), self.assertRaises(ValueError):
                validate(case["schema"], case["value"])

    def test_required_and_additional_fields(self):
        for name, value in examples("positive").items():
            for k in value:
                missing = {a: b for a, b in value.items() if a != k}
                if (name == "verify_rule_patch_input" and k == "ux_threshold") or (
                    name == "calculate_risk_metrics_input" and k.endswith("_score")
                ):
                    from agentarts.workflow.adapter import local_transport

                    validate(name, missing)
                    actual = local_transport(name[:-6], missing)
                    if k == "ux_threshold":
                        self.assertEqual(actual["ux_threshold"], 0.80)
                    else:
                        self.assertEqual(actual["brs_score"], "N/A")
                    with self.assertRaises(ValueError):
                        validate(name, dict(value, **{k: True}))
                else:
                    with self.subTest(name=name, key=k), self.assertRaises(ValueError):
                        validate(name, missing)
            with self.assertRaises(ValueError):
                validate(name, dict(value, unexpected=1))

    def test_evidence_cannot_be_omitted(self):
        finding = examples("positive")["judge_output"]["vulnerabilities"][0]
        for k in ("steps", "preconditions", "rule_id", "evidence"):
            item = deepcopy(finding)
            del item[k]
            with self.assertRaises(ValueError):
                validate("vulnerability", item)
        for k, v in (("valid", False), ("calculation_trace", [])):
            item = deepcopy(finding)
            item["evidence"]["result"][k] = v
            with self.assertRaises(ValueError):
                validate("vulnerability", item)

    def test_cents_bps_and_versions(self):
        for value in (0, 29999, 30000):
            validate("money_cents", value)
        for value in (-1, True, 1.0, 0.2, "10", None, 10**16):
            with self.assertRaises(ValueError):
                validate("money_cents", value)
        for value in (0, 10000):
            validate("ratio_bps", value)
        for value in ("R0", "R01", "R-1", "r1", "R1 "):
            with self.assertRaises(ValueError):
                validate("rule_id", value)

    def test_review_and_failure_cannot_pass(self):
        rt = examples("positive")["retest_response"]
        for status in ("failed", "needs_review", "completed"):
            with self.assertRaises(ValueError):
                validate("retest_response", dict(rt, status=status, retest_status="passed"))
        out = examples("positive")["workflow_output"]
        for k, v in (
            ("retry_count", 3),
            ("random_seed", None),
            ("disclaimer", ""),
            ("status", "completed"),
            ("trace", []),
        ):
            with self.assertRaises(ValueError):
                validate("workflow_output", {**out, k: v})
