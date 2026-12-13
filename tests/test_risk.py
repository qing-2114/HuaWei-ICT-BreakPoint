import unittest

from src.breakpoint_mcp.risk import calculate_risk_metrics, estimate_financial_exposure


class EstimateFinancialExposureTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "loss_per_order_cents": 6840,
            "expected_orders": 10000,
            "exploit_difficulty": 3,
            "has_budget_cap": True,
            "budget_cap_cents": 50000000,
            "time_horizon_hours": 24,
            "simulation_runs": 500,
            "random_seed": 20261212,
        }

    def test_seed_reproducible_and_output_contract(self):
        first = estimate_financial_exposure(self.payload)
        second = estimate_financial_exposure(self.payload)
        self.assertEqual(first, second)
        self.assertLessEqual(first["p50_loss_cents"], first["p95_loss_cents"])
        self.assertLessEqual(first["p95_loss_cents"], first["max_loss_cents"])
        self.assertEqual(len(first["hourly_series"]), 24)
        self.assertEqual(first["hourly_series"][-1]["max_loss_cents"], first["max_loss_cents"])
        self.assertEqual(first["estimate_type"], "parameterized_simulation_not_a_prediction")

    def test_budget_cap_applies_to_all_percentiles_and_hours(self):
        result = estimate_financial_exposure(self.payload)
        self.assertLessEqual(result["max_loss_cents"], self.payload["budget_cap_cents"])
        self.assertTrue(
            all(
                hour["max_loss_cents"] <= self.payload["budget_cap_cents"]
                for hour in result["hourly_series"]
            )
        )

    def test_zero_basis_keeps_full_horizon_and_parameters(self):
        result = estimate_financial_exposure(dict(self.payload, loss_per_order_cents=0))
        points = result["hourly_series"]
        assert len(points) == self.payload["time_horizon_hours"]
        assert result["simulation_parameters"]["simulation_runs"] == self.payload["simulation_runs"]
        assert all(
            x["max_loss_cents"] == x["p95_loss_cents"] == x["p50_loss_cents"] == 0 for x in points
        )

    def test_zero_budget_cap_zeros_exposure(self):
        payload = {**self.payload, "budget_cap_cents": 0}
        result = estimate_financial_exposure(payload)
        self.assertEqual(
            (
                result["p50_loss_cents"],
                result["p95_loss_cents"],
                result["max_loss_cents"],
            ),
            (0, 0, 0),
        )

    def test_uncapped_payload(self):
        payload = {key: value for key, value in self.payload.items() if key != "budget_cap_cents"}
        payload["has_budget_cap"] = False
        result = estimate_financial_exposure(payload)
        self.assertIsNone(result["simulation_parameters"]["budget_cap_cents"])

    def test_rejects_unknown_fields(self):
        with self.assertRaises(ValueError):
            estimate_financial_exposure({**self.payload, "mystery": 1})

    def test_rejects_invalid_numbers_booleans_and_bounds(self):
        for key, value in (
            ("loss_per_order_cents", True),
            ("expected_orders", 0),
            ("exploit_difficulty", 6),
            ("time_horizon_hours", 8761),
            ("simulation_runs", 0),
            ("random_seed", -1),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                estimate_financial_exposure({**self.payload, key: value})

    def test_rejects_inconsistent_budget_cap(self):
        payload = {**self.payload, "has_budget_cap": False}
        with self.assertRaises(ValueError):
            estimate_financial_exposure(payload)
        payload = {key: value for key, value in self.payload.items() if key != "budget_cap_cents"}
        with self.assertRaises(ValueError):
            estimate_financial_exposure(payload)

    def test_rejects_excessive_sampling_work(self):
        with self.assertRaises(ValueError):
            estimate_financial_exposure(
                {**self.payload, "simulation_runs": 20000, "time_horizon_hours": 251}
            )


class CalculateRiskMetricsTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "financial_exposure_score": 80,
            "exploitability_score": 60,
            "impact_scope_score": 40,
            "evidence_confidence_score": 100,
            "loss_before_cents": 1000,
            "loss_after_cents": 250,
        }

    def test_brs_weights_and_reduction_rate(self):
        result = calculate_risk_metrics(self.payload)
        self.assertEqual(result["brs_score"], 71.0)
        self.assertEqual(result["exposure_reduction_rate"], 0.75)
        self.assertEqual(sum(result["brs_weights"].values()), 1)

    def test_zero_baseline_is_not_applicable(self):
        result = calculate_risk_metrics(
            {**self.payload, "loss_before_cents": 0, "loss_after_cents": 0}
        )
        self.assertEqual(result["exposure_reduction_rate"], "N/A")

    def test_missing_component_makes_brs_not_applicable(self):
        result = calculate_risk_metrics(
            {
                key: value
                for key, value in self.payload.items()
                if key != "evidence_confidence_score"
            }
        )
        self.assertEqual(result["brs_score"], "N/A")
        self.assertEqual(result["brs_components"]["evidence_confidence_score"], "N/A")

    def test_missing_evidence_can_be_explicitly_unscorable(self):
        payload = {**self.payload, "evidence_confidence_score": None}
        result = calculate_risk_metrics(payload)
        self.assertEqual(result["brs_score"], "N/A")

    def test_reduction_requires_pair_and_integer_amounts(self):
        with self.assertRaises(ValueError):
            calculate_risk_metrics({**self.payload, "loss_after_cents": None})
        with self.assertRaises(ValueError):
            calculate_risk_metrics({**self.payload, "loss_before_cents": True})

    def test_rejects_invalid_scores_and_unknown_fields(self):
        for value in (-1, 101, True, float("nan")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                calculate_risk_metrics({**self.payload, "financial_exposure_score": value})
        with self.assertRaises(ValueError):
            calculate_risk_metrics({**self.payload, "extra": 1})

    def test_rates_can_be_negative_when_loss_increases(self):
        result = calculate_risk_metrics({**self.payload, "loss_after_cents": 1500})
        self.assertEqual(result["exposure_reduction_rate"], -0.5)


if __name__ == "__main__":
    unittest.main()

    def test_sampled_exploits_never_exceed_available_orders(self):
        payload = {
            "loss_per_order_cents": 1,
            "expected_orders": 1,
            "exploit_difficulty": 1,
            "has_budget_cap": False,
            "time_horizon_hours": 1,
            "simulation_runs": 2000,
            "random_seed": 1,
        }
        result = estimate_financial_exposure(payload)
        self.assertLessEqual(result["max_loss_cents"], 1)
