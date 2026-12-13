import json
from copy import deepcopy

import httpx
import pytest

from agentarts.tests.test_cloud import mock_vote
from tools import panel
from tools.receipt_audit import CASES, summary
from tools.topics import route

DRAFTS = {
    "partial_refund": "退货后按保留商品重算优惠，仅扣回多享差额",
    "order": "严格依原顺序计价并按约定逐步舍入",
    "exclusive": "同一互斥组只核销首个生效优惠",
    "returns": "按留存商品核对累计应退减历史实退，扣除已扣回金额",
    "gift": "赠品资格失效时核对退回状态并据实结算退款",
    "stock": "下单时预占库存并在订单取消时释放",
    "user": "核验用户限额，订单取消后按原帐归还名额",
    "budget": "发放前预占活动预算，取消时按原额释放",
    "claim": "按账户与活动窗口核销领取次数，重复领取只返回原结果",
    "eligibility": "核销时同时检查购买资格和适用商品范围",
}
BOUNDARIES = {
    "最低实付": "按活动约定核验最低实付并限制抵扣",
    "负毛利": "结算前检查负毛利并限制超额优惠",
    "舍入偏差": "逐步记录舍入偏差并核验约定容差",
}


def fixture_vote(system, payload):
    role = next(k for k, rule in panel.EXTRA.items() if rule in system)
    task = payload["task"]
    vote = mock_vote("node_" + role, panel.encode(task))
    if role == "parser":
        vote["focus"] = task["clauses"][-1]["rule_id"]
    elif role == "red":
        vote["priority"] = vote["ready"][::-1]
    elif role == "judge":
        vote["primary"] = vote["verified"][-1]
    elif role == "blue":
        assert task["evidence"][0]["plan_id"] == payload["prior"]["primary"]
        vote["drafts"] = {}
        for row in task["confirmed"]:
            if row["strategy"] == "boundary":
                draft = "，".join(BOUNDARIES[key] for key in task["constraints"])
            else:
                draft = DRAFTS[row["strategy"]]
            vote["drafts"][row["rule_id"]] = draft
    else:
        vote["disposition"] = (
            "manual_review"
            if task["after"]["merchant_loss_cents"] or vote["decision"] != "passed"
            else "release_candidate"
        )
    return vote, 0


@pytest.mark.parametrize("case", list(CASES))
def test_model_order_preserves_full_numeric_matrix(case):
    row = CASES[case]
    if case == "promo-injection-blocked":
        with pytest.raises(ValueError, match="blocked"):
            panel.execute(row["query"], lambda *_: pytest.fail("text reached model"))
        assert row["summary"]["status"] == "failed"
        return
    actual = panel.execute(row["query"], fixture_vote)
    assert actual["channel"] == "test_double" and "stopped_at" not in actual
    assert len(actual["events"]) == 23
    assert not any("receipt" in e for e in actual["events"])
    got = summary(actual["report"])
    expected = deepcopy(row["summary"])
    for d in [got, expected]:
        for field in ("confirmed", "residual"):
            if field in d:
                d[field].sort()
    assert got == expected
    if actual["report"]["status"] != "completed" or got.get("after_loss"):
        assert actual["disposition"] == "manual_review"
    if actual["report"]["status"] == "completed":
        assert set(actual["model_diffs"]) == {
            p["target_rule_id"] for p in actual["report"]["blue_patches"]
        }
        assert len([e for e in actual["events"] if "decision" in e]) == 5
    if case == "08+12":
        assert got["confirmed"] == ["stock_R4", "user_R3"]
        assert list(actual["model_diffs"]) == [
            "R3",
            "R4",
        ]
    if case == "16":
        assert len(actual["model_diffs"]["R3"]["plans"]) == 5
        assert "最低实付" in actual["model_diffs"]["R3"]["after"]


@pytest.mark.parametrize(
    ("case", "wrong"), [("16", "负毛利"), ("17", "最低实付"), ("rounding", "最低实付")]
)
def test_boundary_draft_cannot_switch_policy(case, wrong):
    def switch(system, payload):
        vote, tokens = fixture_vote(system, payload)
        if "drafts" in vote:
            vote["drafts"]["R3"] = BOUNDARIES[wrong]
        return vote, tokens

    record = panel.execute(CASES[case]["query"], switch)
    assert record["stopped_at"] == "node_blue"
    assert record["events"][-1]["stage"] == "decision"
    assert record["disposition"] == "manual_review" and record["model_diffs"] == {}


@pytest.mark.parametrize("field", ["source", "review_status", "version", "scope", "kb_type"])
def test_wrong_card_metadata_not_authoritative(field):
    hits, _ = route("会员八折满减后退货", "B")
    assert len(hits) > 1
    altered = [dict(h, **{field: "other"}) for h in hits]
    assert route("会员八折满减后退货", "B", altered) == ([], [])
    rest = [h for h in hits if h["id"] != "B03"]
    matched, refs = route("会员八折满减后退货", "B", rest)
    assert matched and not refs


def test_empty_retrieval_does_not_send_embedded_defaults(monkeypatch):
    monkeypatch.setattr(panel, "route", lambda *args: ([], []))

    def inspect(system, payload):
        for field in ("templates", "terms", "cards", "references"):
            assert not payload["task"].get(field)
        return fixture_vote(system, payload)

    r = panel.execute(CASES["01+04"]["query"], inspect)
    assert "stopped_at" not in r
    assert any(e.get("excluded_fallback") for e in r["events"])
    assert all(v == {"hits": 0, "accepted": []} for v in r["report"]["knowledge"].values())


def test_original_parenthesis_and_pricing_retained():
    original = "会员日（限指定渠道）每位用户限购五件"
    patch = {
        "target_rule_id": "R1",
        "plan_id": "p",
        "operation": "user",
        "before_text": original,
        "after_text": original + "（核销前核验用户限额，取消时释放）",
        "parameters": {"enforced": True},
    }
    outcome = panel.bind_drafts({"blue_patches": [patch]}, {"R1": DRAFTS["user"]}, "p")
    assert outcome["R1"]["after"] == original + "（" + DRAFTS["user"] + "）"


def reply():
    return {
        "model": panel.MODEL,
        "id": "isolated-test-id",
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"content": '{"focus":"R2"}', "reasoning_content": "private text"},
            }
        ],
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 9,
            "total_tokens": 21,
            "completion_tokens_details": {"reasoning_tokens": 4},
        },
    }


@pytest.mark.parametrize("field", ["prompt_tokens", "total_tokens", "completion_tokens"])
def test_reject_bad_usage(field):
    row = reply()
    row["usage"][field] += 1
    with pytest.raises(ValueError):
        panel.provider_receipt(row)


def test_request_uses_reasoning_and_redacts_private_data(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test")

    def answer(self, url, headers, json):
        assert json["thinking"] == {"type": "enabled"} and json["reasoning_effort"] == "high"
        assert json["response_format"] == {"type": "json_object"}
        return httpx.Response(200, json=reply(), request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.Client, "post", answer)
    result, receipt = panel.model_call("JSON", {"task": {}, "prior": {}})
    assert (
        result == {"focus": "R2"} and receipt["tokens"] == 21 and receipt["reasoning_tokens"] == 4
    )
    assert "isolated-test-id" not in json.dumps(receipt)
    assert "private text" not in json.dumps(result)


def test_reused_provider_receipt_stops_second_role(monkeypatch):
    def answer(self, url, headers, json):
        body = reply()
        vote, _ = fixture_vote(
            json["messages"][0]["content"], panel.loads(json["messages"][1]["content"])
        )
        body["choices"][0]["message"]["content"] = panel.encode(vote)
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.Client, "post", answer)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test")
    record = panel.execute(CASES["01+04"]["query"])
    assert record["stopped_at"] == "node_red" and record["events"][-1]["stage"] == "receipt"
    assert record["disposition"] == "manual_review"
    assert "private text" not in panel.encode(record)
    assert "isolated-test-id" not in panel.encode(record)


def test_public_observations_have_two_separate_intervals():
    from datetime import datetime
    from pathlib import Path
    from statistics import median

    folder = Path(__file__).resolve().parents[1] / "docs"
    last = None
    assets = None
    for suffix, count, seconds, p50, maximum in [
        ("", 24, 30, 375.5, 1315),
        ("_second", 30, 20, 375, 1320),
    ]:
        rows = [
            json.loads(line)
            for line in (folder / f"public_console_v152{suffix}.jsonl").read_text().splitlines()
        ]
        assert [r["sample"] for r in rows] == list(range(1, count + 1))
        assert median(r["ms"] for r in rows) == p50 and max(r["ms"] for r in rows) == maximum
        for r in rows:
            current = datetime.fromisoformat(r["utc"])
            if last is not None:
                assert (current - last).total_seconds() >= (60 if r["sample"] == 1 else seconds)
            last = current
            assets = assets or r["assets"]
            assert r["assets"] == assets and len(assets) == 3
            assert r["os"] == "Darwin" and r["ok"] and not r["bridge_configured"]
            assert r["version"] == "1.5.2"
            if r["sample"] in (1, count):
                assert r["source"] == "LOCAL_REAL_MCP" and r["isolated"] == 404 and r["replay"]
                assert r["retest"] == "passed" and r["ux"] == 0.8
