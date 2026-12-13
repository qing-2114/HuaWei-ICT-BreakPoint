import hashlib
import json
from datetime import datetime
from pathlib import Path

from agentarts.cloud.snapshot import MANIFEST, checked_sources

ROOT = Path(__file__).resolve().parents[1]


def test_live_trial_records_match_graph_and_synthetic_results():
    trial = json.loads((ROOT / "docs/agentarts_trial_v152.json").read_text(encoding="utf-8"))
    fixtures = json.loads((ROOT / "tools/cases_v151.json").read_text(encoding="utf-8"))
    graph = json.loads(MANIFEST.read_bytes())
    assert trial["graph_sha256"] == hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
    assert len(checked_sources(graph)) == 13
    assert trial["node_order"] == [node["id"] for node in graph]
    roles = [n["name"] for n in graph if n["type"] == "LLM"]
    checks = dict.fromkeys(["Parser", "Red", "Judge", "Blue", "Retest"], "matched")
    assert len(roles) == len(checks) and all(
        n.startswith(r) for n, r in zip(roles, checks, strict=True)
    )
    assert trial["model"] == "deepseek-v4.1-flash-1017" and trial["thinking"] is True
    rows = trial["runs"]
    assert [r["fixture"] for r in rows] == ["01+04", "01+04", "01+04", "05", "16"]
    for row in rows:
        case = fixtures[row["fixture"]]
        query = json.loads(json.dumps(case["query"]))
        query["request"]["business_params"]["cost_ratio_bps"] = row["cost_ratio_bps"]
        raw = json.dumps(query, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        assert hashlib.sha256(raw).hexdigest() == row["query_sha256"]
        expect = case["summary"]
        if row["cost_ratio_bps"] == 6400:
            assert query["request"] == fixtures["promo-cost-6400"]["query"]["request"]
            expect = fixtures["promo-cost-6400"]["summary"]
        elapsed = datetime.fromisoformat(row["end"]) - datetime.fromisoformat(row["start"])
        assert abs(elapsed.total_seconds() - row["seconds"]) < 1
        assert len(row["node_ms"]) == row["successful_nodes"] == len(graph) == 23
        assert all(0 < ms < row["seconds"] * 1000 for ms in row["node_ms"])
        assert row["role_checks"] == checks and row["source"] == "AGENTARTS_PYTHON"
        assert row["retest_status"] == expect["retest"]
        assert row["error_code"] == expect["terminal_code"]
        assert row["patch_version"] == "v" + str(expect["rounds"] + 1)
        if row["status"] == "completed":
            assert row["post_patch_loss_cents"] == expect["after_loss"]
            kept, total = row["retained"]
            assert kept / total == expect["ux"]
        else:
            assert row["status"] == "needs_review" and row["retry_count"] == 2
        if "brs" in row:
            assert row["brs"] == [expect["brs"], expect["after_brs"]]
        assert sorted(row["term_cards"]) == ["B01", "B02", "B03", "B04", "B05"]
    assert rows[0]["query_sha256"] == rows[2]["query_sha256"] != rows[1]["query_sha256"]
    assert all(r["observed_hits"] == {"B": 5, "A": 5, "C": 5} for r in rows[2:])
    assert rows[2]["matched_text"] == ["A03", "B03", "C03"]
