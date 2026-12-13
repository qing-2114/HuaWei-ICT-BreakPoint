from copy import deepcopy

import pytest

from tools import receipt_audit as audit


@pytest.fixture(scope="module")
def runner():
    audit.SnapshotTests.setUpClass()
    return audit.SnapshotTests()


@pytest.mark.parametrize("key", audit.CASES)
def test_release_matrix(runner, key):
    out = audit.replay(runner, key)
    if out["rounds"]:
        assert out["role_checks"] == dict.fromkeys(
            ("Parser", "Red", "Judge", "Blue", "Retest"), "matched"
        )
        for group in out["rounds"]:
            assert [r["plan_id"] for r in group["results"]] == audit.CASES[key]["summary"][
                "confirmed"
            ]
            assert group["verification"]["normal_user_scenarios_total"] == 5
    if key == "16":
        assert out["retest_status"] == "passed"
        assert out["merchant_loss_after_cents"] == 2301
        assert out["exploit_gain_after_cents"] == 0
    if key == "promo-cost-6400":
        assert out["status"] == "needs_review"
        assert out["error"]["code"] == "MAX_RETRY_EXCEEDED"
        assert len(out["rounds"]) == 2


def test_tool_replay(runner):
    out = audit.replay(runner, "01+04")
    inputs = audit.tool_inputs(out)
    results = {name: tool(inputs[name]) for name, tool in audit.TOOLS.items()}
    assert results["simulate_promo_exploit"] == out["vulnerabilities"][0]["evidence"]["result"]
    assert results["verify_rule_patch"] == out["rounds"][0]["results"][0]["verification"]
    assert results["estimate_financial_exposure"]["max_loss_cents"] == out["max_loss_before_cents"]
    assert results["calculate_risk_metrics"]["brs_score"] == out["brs_score_before"]
    assert results["risk_after"]["brs_score"] == out["brs_score_after"]


def test_reject_wrong_card_or_incomplete_result(runner):
    key = "16"
    expected = audit.replay(runner, key)
    out = deepcopy(expected)
    for lib, node in (("A", "node_cases"), ("B", "node_parse"), ("C", "node_scope")):
        ids = list(runner.nodes[node].__globals__["CATALOG"])[:5]
        out["knowledge"][lib] = {"hits": 5, "accepted": ids}
    case = audit.CASES[key]
    row = {"query": case["query"], "output": out, "bridge": case["summary"]}
    audit.check_trial(row, key, expected, runner)
    cards = out["knowledge"]["B"]["accepted"]
    cards[0] = "C01"
    with pytest.raises(ValueError, match=r"16\.B"):
        audit.check_trial(row, key, expected, runner)
    cards[0] = "B01"
    results = out["rounds"][-1]["results"]
    results[-1]["simulation"]["merchant_loss_cents"] += 1
    with pytest.raises(ValueError, match="merchant_loss_cents"):
        audit.check_trial(row, key, expected, runner)
    results.pop()
    with pytest.raises(ValueError, match=r"results\.length"):
        audit.check_trial(row, key, expected, runner)


@pytest.mark.parametrize("value", [True, 1.0, "1", None])
def test_money_is_strict(value):
    with pytest.raises(ValueError):
        audit.compare({"cents": value}, {"cents": 1}, "record")
    audit.compare({"ux_preservation_score": 1}, {"ux_preservation_score": 1.0}, "metric")


def test_archive_mismatch_stops_before_parsing(tmp_path):
    (tmp_path / "v1.5.1-三栏主案例.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="主案例"):
        audit.verify_files(tmp_path, tmp_path)


def test_repeated_receipt_cannot_replace_first():
    key = "01+04"
    workflow = {"saved": "2026-12-13T09:00:00Z", "published": "2026-12-13T10:00:00Z"}
    trials = {
        key + "+" * i: {
            "started_at": f"2026-12-13T09:0{i}:01Z",
            "recorded": f"2026-12-13T09:0{i}:59Z",
        }
        for i in range(3)
    }
    assert list(audit.ordered_trials(trials, workflow, key)) == list(trials.values())
    trials[key] = trials[key + "+"]
    with pytest.raises(ValueError, match="trial_time"):
        list(audit.ordered_trials(trials, workflow, key))
