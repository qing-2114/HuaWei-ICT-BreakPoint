import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).absolute().parents[1] / "src"))

from src.breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch


class PromoTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "currency": "CNY",
            "items": [
                {"sku": "main", "unit_price": 30000, "quantity": 1, "cost": 18000},
                {"sku": "filler", "unit_price": 10000, "quantity": 1, "cost": 5000},
            ],
            "promotion_rules": [
                {
                    "rule_id": "R1",
                    "type": "threshold_off",
                    "threshold": 30000,
                    "discount": 5000,
                },
                {"rule_id": "R2", "type": "member_rate", "rate_bps": 8800},
                {"rule_id": "R3", "type": "coupon", "amount": 4000, "stackable": True},
            ],
            "exploit_action": "partial_refund",
            "refund_sku": "filler",
            "refund_policy": {"recalculate_or_claw_back_benefit": False},
        }

    def test_example_calculation_and_discount_order(self):
        result = simulate_promo_exploit(self.payload)
        self.assertEqual(result["final_paid_cents"], 26800)
        self.assertEqual(result["refund_cents"], 10000)
        self.assertEqual(result["merchant_net_cents"], 16800)
        self.assertEqual(result["merchant_profit_cents"], -1200)
        self.assertEqual(result["merchant_loss_cents"], 1200)
        self.assertEqual(result["exploit_gain_cents"], 3300)

    def test_deterministic_and_does_not_mutate_payload(self):
        source = copy.deepcopy(self.payload)
        first = simulate_promo_exploit(source)
        self.assertEqual(first, simulate_promo_exploit(source))
        self.assertEqual(source, self.payload)

    def test_half_up_rounding(self):
        payload = copy.deepcopy(self.payload)
        payload["items"] = [{"sku": "odd", "unit_price": 5, "quantity": 1, "cost": 1}]
        payload["promotion_rules"] = [{"rule_id": "rate", "type": "member_rate", "rate_bps": 5000}]
        payload["refund_sku"] = "odd"
        self.assertEqual(simulate_promo_exploit(payload)["final_paid_cents"], 3)

    def test_threshold_boundary_coupon_and_empty_discounts(self):
        payload = copy.deepcopy(self.payload)
        payload["items"] = [{"sku": "main", "unit_price": 29999, "quantity": 1, "cost": 1}]
        payload["promotion_rules"] = [
            {
                "rule_id": "threshold",
                "type": "threshold_off",
                "threshold": 30000,
                "discount": 5000,
            },
            {"rule_id": "coupon", "type": "coupon", "amount": 50000, "stackable": True},
        ]
        payload["refund_sku"] = "main"
        self.assertEqual(simulate_promo_exploit(payload)["final_paid_cents"], 0)

    def test_non_stackable_coupon_skipped_after_other_discount(self):
        payload = copy.deepcopy(self.payload)
        payload["promotion_rules"][-1]["stackable"] = False
        result = simulate_promo_exploit(payload)
        self.assertEqual(result["final_paid_cents"], 30800)
        self.assertIn("skipped non-stackable coupon", result["calculation_trace"][-2])

    def test_clawback_refunds_difference_after_recalculation(self):
        payload = copy.deepcopy(self.payload)
        payload["refund_policy"]["recalculate_or_claw_back_benefit"] = True
        result = simulate_promo_exploit(payload)
        self.assertEqual(result["refund_cents"], 8800)
        self.assertEqual(result["merchant_loss_cents"], 0)
        self.assertEqual(result["exploit_gain_cents"], 0)

    def test_rejects_invalid_payloads(self):
        mutations = [
            lambda p: p.update(extra=True),
            lambda p: p.update(currency="USD"),
            lambda p: p["items"][0].update(quantity=True),
            lambda p: p["items"][0].update(sku="filler"),
            lambda p: p["promotion_rules"][0].update(unknown=1),
            lambda p: p["promotion_rules"][1].update(rate_bps=10001),
            lambda p: p["promotion_rules"][0].update(rule_id="R2"),
            lambda p: p["promotion_rules"].reverse(),
            lambda p: p.update(exploit_action="full_refund"),
            lambda p: p.update(refund_sku="missing"),
            lambda p: p["refund_policy"].update(recalculate_or_claw_back_benefit=1),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                payload = copy.deepcopy(self.payload)
                mutate(payload)
                with self.assertRaises(ValueError):
                    simulate_promo_exploit(payload)

    def test_patch_effectiveness_and_ux_preservation(self):
        before = copy.deepcopy(self.payload)
        after = copy.deepcopy(self.payload)
        after["refund_policy"]["recalculate_or_claw_back_benefit"] = True
        normal_before = copy.deepcopy(before)
        normal_before["promotion_rules"] = []
        normal_after = copy.deepcopy(normal_before)
        normal_after["refund_policy"]["recalculate_or_claw_back_benefit"] = True
        result = verify_rule_patch(
            {
                "attack_before": before,
                "attack_after": after,
                "normal_user_scenarios": [{"before": normal_before, "after": normal_after}],
            }
        )
        self.assertTrue(result["patch_effective"])
        self.assertEqual(result["post_patch_loss_cents"], 0)
        self.assertEqual(result["remaining_attack_paths"], [])
        self.assertEqual(result["normal_user_scenarios_total"], 1)
        self.assertEqual(result["normal_user_scenarios_preserved"], 1)
        self.assertEqual(result["ux_preservation_score"], 1.0)

    def test_retest_requires_patch_and_ux_threshold(self):
        before = copy.deepcopy(self.payload)
        after = copy.deepcopy(self.payload)
        after["refund_policy"]["recalculate_or_claw_back_benefit"] = True
        normal_before = copy.deepcopy(before)
        normal_before["promotion_rules"] = []
        normal_after = copy.deepcopy(normal_before)
        normal_after["refund_policy"]["recalculate_or_claw_back_benefit"] = True
        result = verify_rule_patch(
            {
                "attack_before": before,
                "attack_after": after,
                "normal_user_scenarios": [{"before": normal_before, "after": normal_after}],
            }
        )
        self.assertTrue(result["patch_effective"])
        self.assertTrue(result["retest_passed"])
        self.assertEqual(result["ux_threshold"], 0.8)

    def test_rejects_invalid_ux_threshold(self):
        with self.assertRaises(ValueError):
            verify_rule_patch(
                {
                    "attack_before": self.payload,
                    "attack_after": self.payload,
                    "normal_user_scenarios": [{"before": self.payload, "after": self.payload}],
                    "ux_threshold": 1.1,
                }
            )

    def test_patch_without_pre_patch_loss_is_not_marked_effective(self):
        before = copy.deepcopy(self.payload)
        before["refund_policy"]["recalculate_or_claw_back_benefit"] = True
        result = verify_rule_patch(
            {
                "attack_before": before,
                "attack_after": before,
                "normal_user_scenarios": [{"before": before, "after": before}],
            }
        )
        self.assertFalse(result["patch_effective"])

    def test_refund_change_is_counted_as_ux_regression(self):
        before = copy.deepcopy(self.payload)
        after = copy.deepcopy(self.payload)
        after["refund_policy"]["recalculate_or_claw_back_benefit"] = True
        result = verify_rule_patch(
            {
                "attack_before": self.payload,
                "attack_after": after,
                "normal_user_scenarios": [{"before": before, "after": after}],
            }
        )
        self.assertEqual(result["normal_user_scenarios_preserved"], 0)
        self.assertEqual(result["ux_preservation_score"], 0.0)

    def test_patch_with_residual_attack_and_ux_regression(self):
        before = copy.deepcopy(self.payload)
        after = copy.deepcopy(self.payload)
        same = copy.deepcopy(self.payload)
        result = verify_rule_patch(
            {
                "attack_before": before,
                "attack_after": after,
                "normal_user_scenarios": [
                    {
                        "before": same,
                        "after": {**copy.deepcopy(same), "promotion_rules": []},
                    }
                ],
            }
        )
        self.assertFalse(result["patch_effective"])
        self.assertGreater(result["post_patch_loss_cents"], 0)
        self.assertEqual(result["normal_user_scenarios_preserved"], 0)

    def test_verify_rejects_bad_contract(self):
        with self.assertRaises(ValueError):
            verify_rule_patch(
                {
                    "attack_before": self.payload,
                    "attack_after": self.payload,
                    "normal_user_scenarios": [],
                    "extra": 1,
                }
            )
        with self.assertRaises(ValueError):
            verify_rule_patch(
                {
                    "attack_before": self.payload,
                    "attack_after": self.payload,
                    "normal_user_scenarios": [],
                }
            )


if __name__ == "__main__":
    unittest.main()
