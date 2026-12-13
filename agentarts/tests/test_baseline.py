import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRECHECK = {
    "README.md": "8807edbc2ecbb5d5828abd8335dc16c54cad7717a914eda3ffa0d616eca15213",
    "check.py": "e7f6719df366c00226a7e209959246fd7f6aec360e67188df6e7ffddc56e40fe",
    "runs.json": "fd2f1c9db44f7b97b0bfbca15ec2585f61772a9993d4c028db0295f37536baec",
    "system.txt": "b4c4377590ed9cef99d2d29202b8d36e467d68f615a7d6ffc27bd4b6c0692dcc",
}


def read(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class BaselineTests(unittest.TestCase):
    def test_precheck_unchanged(self):
        for filename, checksum in PRECHECK.items():
            with self.subTest(filename=filename):
                content = (ROOT / "precheck" / filename).read_bytes()
                self.assertEqual(hashlib.sha256(content).hexdigest(), checksum)

    def test_attack_matches_proposal_and_console_query(self):
        runs = read("precheck/runs.json")
        mixed = next(run for run in runs if run["case"] == "mixed")
        request = read("benchmarks/main_case.json")
        self.assertEqual(
            request,
            {
                "scenario_type": "ecommerce_promo",
                "raw_rule_text": mixed["query"],
                "business_params": {
                    "average_order_value_cents": 30000,
                    "cost_ratio_bps": 6000,
                    "expected_orders": 10000,
                    "budget_cap_cents": 50000000,
                },
                "random_seed": 20261212,
            },
        )
        for value in [request["random_seed"], *request["business_params"].values()]:
            self.assertIs(type(value), int)
        self.assertEqual(
            set(mixed["output"]["missing_fields"]),
            {
                "stacking_policy",
                "stacking_order",
                "refund_recalculation",
                "user_limit",
                "budget_cap",
            },
        )

    def test_review_cases_no_fabricated_expectations(self):
        review = read("benchmarks/normal_user_review_draft.json")
        self.assertEqual(set(review), {"notice", "scenarios"})
        self.assertEqual(review["notice"], "评审草案，确定性预期值以清的 MCP 为准")
        cases = review["scenarios"]
        self.assertEqual(len(cases), 5)
        self.assertEqual(len({case["case_id"] for case in cases}), 5)
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(
                    set(case),
                    {
                        "case_id",
                        "subtotal_cents",
                        "returned_cents",
                        "member",
                        "coupon",
                        "expected",
                        "basis",
                    },
                )
                self.assertTrue(case["case_id"].strip())
                self.assertTrue(case["basis"].strip())
                self.assertEqual(case["expected"], "unknown")
                for key in ("member", "coupon"):
                    self.assertIs(type(case[key]), bool)
                for key in ("subtotal_cents", "returned_cents"):
                    self.assertIs(type(case[key]), int)
                    self.assertGreaterEqual(case[key], 0)
                self.assertLess(case["returned_cents"], case["subtotal_cents"])
        self.assertEqual(
            {(c["subtotal_cents"], c["returned_cents"], c["member"], c["coupon"]) for c in cases},
            {
                (40000, 0, True, True),
                (29999, 0, False, False),
                (30000, 0, False, False),
                (35000, 5000, False, False),
                (30000, 5000, True, False),
            },
        )
