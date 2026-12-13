import math
import random

_EXPOSURE_FIELDS = {
    "loss_per_order_cents",
    "expected_orders",
    "exploit_difficulty",
    "has_budget_cap",
    "budget_cap_cents",
    "time_horizon_hours",
    "simulation_runs",
    "random_seed",
}
_SCORE_FIELDS = {
    "financial_exposure_score",
    "exploitability_score",
    "impact_scope_score",
    "evidence_confidence_score",
    "loss_before_cents",
    "loss_after_cents",
}
_WEIGHTS = {
    "financial_exposure_score": 0.35,
    "exploitability_score": 0.25,
    "impact_scope_score": 0.20,
    "evidence_confidence_score": 0.20,
}
_MAX_EXPECTED_ORDERS = 1_000_000
_MAX_HOURS = 8_760
_MAX_RUNS = 20_000
_MAX_HOURLY_SAMPLES = 5_000_000
_MAX_CENTS = 10**15


def _integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def _fields(payload, allowed, required):
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dict")
    unknown = payload.keys() - allowed
    missing = required - payload.keys()
    if unknown:
        raise ValueError(f"unknown fields: {', '.join(sorted(map(str, unknown)))}")
    if missing:
        raise ValueError(f"missing fields: {', '.join(sorted(missing))}")


def _percentile(values, percentile):
    return sorted(values)[max(0, math.ceil(percentile * len(values)) - 1)]


def estimate_financial_exposure(payload: dict) -> dict:
    required = _EXPOSURE_FIELDS - {"budget_cap_cents"}
    _fields(payload, _EXPOSURE_FIELDS, required)
    loss = _integer(payload["loss_per_order_cents"], "loss_per_order_cents", 0, _MAX_CENTS)
    orders = _integer(payload["expected_orders"], "expected_orders", 1, _MAX_EXPECTED_ORDERS)
    difficulty = _integer(payload["exploit_difficulty"], "exploit_difficulty", 1, 5)
    hours = _integer(payload["time_horizon_hours"], "time_horizon_hours", 1, _MAX_HOURS)
    runs = _integer(payload["simulation_runs"], "simulation_runs", 1, _MAX_RUNS)
    seed = _integer(payload["random_seed"], "random_seed", 0, 2**63 - 1)
    capped = payload["has_budget_cap"]
    if type(capped) is not bool:
        raise ValueError("has_budget_cap must be a boolean")
    if capped:
        if "budget_cap_cents" not in payload:
            raise ValueError("budget_cap_cents is required when has_budget_cap is true")
        cap = _integer(payload["budget_cap_cents"], "budget_cap_cents", 0, _MAX_CENTS)
    else:
        if "budget_cap_cents" in payload:
            raise ValueError("budget_cap_cents requires has_budget_cap to be true")
        cap = None
    if not capped and loss * orders > _MAX_CENTS:
        raise ValueError("uncapped maximum exposure exceeds 1000000000000000 cents")
    if runs * hours > _MAX_HOURLY_SAMPLES:
        raise ValueError("simulation_runs multiplied by time_horizon_hours exceeds 5000000")

    rng = random.Random(seed)
    base, remainder = divmod(orders, hours)
    hourly_orders = [base + (hour < remainder) for hour in range(hours)]
    success_rate = 1 / (difficulty + 1)
    cumulative_runs = [0] * runs
    cumulative_losses = []
    hourly_series = []

    for hour, order_count in enumerate(hourly_orders, 1):
        if loss == 0 or cap == 0:
            hourly_series.append(
                {
                    "hour": hour,
                    "p50_loss_cents": 0,
                    "p95_loss_cents": 0,
                    "max_loss_cents": 0,
                }
            )
            continue
        mean = order_count * success_rate
        deviation = math.sqrt(order_count * success_rate * (1 - success_rate))
        for run in range(runs):
            exploited = (
                min(order_count, max(0, round(rng.gauss(mean, deviation)))) if order_count else 0
            )
            next_total = cumulative_runs[run] + exploited * loss
            cumulative_runs[run] = min(next_total, cap) if cap is not None else next_total
        cumulative_losses = cumulative_runs.copy()
        hourly_series.append(
            {
                "hour": hour,
                "p50_loss_cents": _percentile(cumulative_losses, 0.50),
                "p95_loss_cents": _percentile(cumulative_losses, 0.95),
                "max_loss_cents": max(cumulative_losses),
            }
        )

    return {
        "p50_loss_cents": _percentile(cumulative_runs, 0.50),
        "p95_loss_cents": _percentile(cumulative_runs, 0.95),
        "max_loss_cents": max(cumulative_runs),
        "hourly_series": hourly_series,
        "simulation_parameters": {
            "loss_per_order_cents": loss,
            "expected_orders": orders,
            "exploit_difficulty": difficulty,
            "has_budget_cap": capped,
            "budget_cap_cents": cap,
            "time_horizon_hours": hours,
            "simulation_runs": runs,
            "random_seed": seed,
            "exploit_success_rate_assumption": success_rate,
        },
        "estimate_type": "parameterized_simulation_not_a_prediction",
        "assumptions": [
            "orders are distributed as evenly as possible across hours",
            "per-order exploit probability equals 1 divided by exploit difficulty plus one",
            "hourly exploit counts use a normal approximation to a binomial distribution",
        ],
    }


def calculate_risk_metrics(payload: dict) -> dict:
    _fields(payload, _SCORE_FIELDS, set())
    components = {}
    scoreable = True
    for name in _WEIGHTS:
        value = payload.get(name)
        if value is None:
            components[name] = "N/A"
            scoreable = False
            continue
        if type(value) not in (int, float) or not 0 <= value <= 100:
            raise ValueError(f"{name} must be a finite number from 0 to 100")
        if type(value) is float and not math.isfinite(value):
            raise ValueError(f"{name} must be a finite number from 0 to 100")
        components[name] = float(value)

    before = payload.get("loss_before_cents")
    after = payload.get("loss_after_cents")
    if (before is None) != (after is None):
        raise ValueError("loss_before_cents and loss_after_cents must be supplied together")
    if before is None:
        reduction = "N/A"
    else:
        before = _integer(before, "loss_before_cents", 0, _MAX_CENTS)
        after = _integer(after, "loss_after_cents", 0, _MAX_CENTS)
        reduction = "N/A" if before == 0 else (before - after) / before

    brs = sum(components[key] * weight for key, weight in _WEIGHTS.items()) if scoreable else "N/A"
    return {
        "brs_score": round(brs, 2) if scoreable else "N/A",
        "brs_components": components,
        "brs_weights": _WEIGHTS.copy(),
        "exposure_reduction_rate": reduction,
    }
