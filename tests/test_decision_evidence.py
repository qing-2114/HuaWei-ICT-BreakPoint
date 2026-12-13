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
    "returns": "按留存商品核对累计应退减历史实退，已扣回金额仅作核对",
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


def run_trial(case, vote, *, empty=False):
    from agentarts.knowledge.search import content, load_cards
    from tools.role_trial import build

    scripts, prompts = build()
    values = {}
    for node in panel.CHAIN:
        key, kind = node["id"], node["type"]
        args = {k: values[p][f] for k, (p, f, _) in node["inputs"].items()}
        if kind == "Start":
            values[key] = {"query": case}
        elif kind == "Code":
            namespace = {}
            exec(compile(scripts[key], key, "exec"), namespace)
            values[key] = namespace["main"](args)
        elif kind == "KnowledgeRepo":
            hits = [] if empty else [{"content": content(c)} for c in load_cards(panel.LIBS[key])]
            values[key] = {"output_list": hits}
        elif kind == "LLM":
            reply, _ = vote(prompts[key], json.loads(args["task"]))
            values[key] = {"raw_output": panel.encode(reply)}
        else:
            assert kind == "End" and len(values) == 22
            return json.loads(args["result"])
    raise AssertionError("missing terminal node")


@pytest.mark.parametrize("key", ["01+04", "05", "08+12", "16", "promo-cost-6400", "03"])
def test_trial_prompts_match_panel(key):
    from tools.role_trial import FIXTURES

    assert key in FIXTURES
    requests = []

    def record(system, data):
        requests.append((system, panel.encode(data)))
        return fixture_vote(system, data)

    baseline = panel.execute(CASES[key]["query"], record)
    trial = run_trial(key, record)
    assert len(requests) == 10 and requests[:5] == requests[5:]
    assert trial["case"] == key
    assert trial["diffs"] == baseline["model_diffs"]
    assert trial["draft_scope"] == "human_review_only"
    assert trial["prior"]["disposition"] == baseline["disposition"]
    assert trial["rounds"] == len(baseline["report"]["rounds"])
    assert trial["status"] == baseline["report"]["status"]


def test_trial_guard_and_empty_knowledge():
    with pytest.raises(ValueError, match="synthetic input only"):
        run_trial("unlisted", fixture_vote)

    def empty_check(system, data):
        for name in ("terms", "cards", "templates", "references"):
            assert not data["task"].get(name)
        return fixture_vote(system, data)

    result = run_trial("05", empty_check, empty=True)
    assert result["found"] == {"A": [], "B": [], "C": []}


def test_trial_rejects_missing_decisions():
    def corrupt(system, data):
        vote, tokens = fixture_vote(system, data)
        if "priority" in vote:
            vote["priority"].pop()
        return vote, tokens

    with pytest.raises(ValueError, match="lost plan"):
        run_trial("08+12", corrupt)


@pytest.mark.parametrize("bad", ["extra", "unrelated"])
def test_reject_trial_off_scope_draft(bad):
    def invalid(system, data):
        vote, tokens = fixture_vote(system, data)
        if "drafts" in vote:
            assert set(data["task"]["mechanisms"]) == {"partial_refund"}
            if bad == "extra":
                vote["constraints"] = {}
            else:
                vote["drafts"]["R4"] += "，多次退货还应核对历史实退"
        return vote, tokens

    with pytest.raises(ValueError, match=r"blue|unrelated returns"):
        run_trial("01+04", invalid)


def test_role_trial_sandbox_uses_supported_regex_calls():
    from tools.role_trial import build

    scripts, prompts = build()
    assert len(prompts) == 5 and len(scripts) == 13
    for script in scripts.values():
        assert "re.compile(" not in script
        assert script.count("def main(") == 1


@pytest.mark.parametrize(
    ("key", "rule", "text", "reason"),
    [
        ("05", "R4", "按累计应退金额扣除历史实退与已扣回金额后确定本次应退", "duplicate recovery"),
        ("05", "R4", "累计应退减历史实退，减去已扣回金额后核对已扣回记录", "duplicate recovery"),
        ("08+12", "R3", "核验用户限购次数，取消订单时归还", "quota unit"),
        ("01+04", "R4", "按保留商品重算优惠并扣回差额，退款前展示分摊明细", "unsafe draft"),
    ],
)
def test_trial_business_semantics(key, rule, text, reason):
    def inject(system, data):
        vote, tokens = fixture_vote(system, data)
        if "drafts" in vote:
            vote["drafts"][rule] = text
        return vote, tokens

    with pytest.raises(ValueError, match=reason):
        run_trial(key, inject)
    result = panel.execute(CASES[key]["query"], inject)
    assert result["stopped_at"] == "node_blue"
    assert result["model_diffs"] == {}


def test_model_only_receives_applicable_quota_unit():
    def exact(system, data):
        task = data["task"]
        if "confirmed" in task:
            units = {p["rule_id"]: p.get("unit") for p in task["confirmed"]}
            assert units == {"R3": "件数", "R4": None}
            assert "次数" not in task["mechanisms"]["user"]
        return fixture_vote(system, data)

    assert run_trial("08+12", exact)["status"] == "completed"


def test_boundary_trial_keeps_accounting_distinct_from_technical_verdict():
    def observe(system, data):
        task = data["task"]
        if "verification" in task:
            assert task["require_zero_loss"] is False
            assert task["after"]["merchant_loss_cents"] == 2301
            assert set(task["assessment"]) == {"decision", "disposition"}
        return fixture_vote(system, data)

    row = run_trial("16", observe)
    assert row["votes"]["retest"]["decision"] == "passed"
    assert row["prior"]["disposition"] == "manual_review"

    def revise_amount(system, data):
        ballot, tokens = fixture_vote(system, data)
        if "drafts" in ballot:
            ballot["drafts"]["R3"] = "按最低实付一百分的档位执行并核对超额抵扣"
        return ballot, tokens

    with pytest.raises(ValueError, match="boundary amount drift"):
        run_trial("16", revise_amount)


def test_observed_role_choices_bind_to_numeric_plans():
    from tools.role_trial import FIXTURES, build

    record = json.loads((panel.ROOT / "docs/role_trial_v152.json").read_text())
    assert record["digest_sha256"] == panel.digest(build())
    cases = [row["case"] for row in record["completed"]]
    assert sorted(cases) == sorted(FIXTURES)
    for row in record["completed"]:
        assert 0 < row["ms"] < 120000

        def replay(system, data, observed=row):
            vote, tokens = fixture_vote(system, data)
            for key in ("focus", "priority", "primary", "drafts", "disposition"):
                if key in vote:
                    vote[key] = observed[key]
            return vote, tokens

        output = run_trial(row["case"], replay)
        assert output["draft_scope"] == "human_review_only"
        held = row["case"] in ("16", "promo-cost-6400")
        assert row["disposition"] == ("manual_review" if held else "release_candidate")
        if row["case"] == "promo-cost-6400":
            assert not output["diffs"]
        else:
            for target, draft in row["drafts"].items():
                assert output["diffs"][target]["after"].endswith("（" + draft + "）")


def test_trial_never_applies_exclusive_policy_to_unrelated_coupons():
    def omitted_scope(system, data):
        vote, tokens = fixture_vote(system, data)
        if "drafts" in vote:
            vote["drafts"]["R4"] = "多张优惠券同时符合条件时，仅核销首个符合条件的优惠券。"
        return vote, tokens

    with pytest.raises(ValueError, match="draft mechanism"):
        run_trial("03", omitted_scope)
    result = panel.execute(CASES["03"]["query"], omitted_scope)
    assert result["disposition"] == "manual_review" and not result["model_diffs"]
