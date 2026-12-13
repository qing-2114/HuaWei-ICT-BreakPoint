import argparse
import json
from pathlib import Path

from breakpoint_api.evidence import confirm_attack, confirm_cloud
from breakpoint_api.mcp_verifier import checks, digest
from breakpoint_api.orchestrator import _normalize_cloud_response
from tools.evidence_report import FIELDS, outcome, render
from tools.receipt_audit import CASES, TOOLS, SnapshotTests, compare, require

ARCHIVE = Path(__file__).with_name("receipts_v152.json")
FINGERPRINT = "05ce41239b15456387da5b9777de496b271d7c63763741faef89a030b8484c39"
TITLES = {
    "01+04": "部分退货后仍保留满减优惠",
    "promo-cost-6400": "成本率升至 64%，两轮后仍亏损",
    "16": "守住最低实付，单笔仍有亏损",
    "09": "缺少用户历史，限购风险待核实",
    "promo-injection-blocked": "拦截要求绕过审核的输入",
}


def reproduce(key, row, runner):
    query = {**CASES[key]["query"], "scenario_id": row["scenario_id"]}
    cloud = runner.replay(json.dumps(query, ensure_ascii=False))
    attack, _ = _normalize_cloud_response(cloud, query)
    expected = {
        "roles": cloud["role_checks"],
        "status": attack["status"],
        "terminal": (cloud.get("error") or {}).get("code"),
        "can_retest": bool(cloud["rounds"]),
        "retest": cloud["retest_status"],
        "rounds": len(cloud["rounds"]),
        "loss_after": cloud.get("merchant_loss_after_cents") if cloud["rounds"] else None,
        "brs_before": cloud.get("brs_score_before"),
        "brs_after": cloud.get("brs_score_after"),
        "ux": cloud.get("ux_preservation_score") if cloud["rounds"] else None,
    }
    aliases = {"brs_after": "brs_score_after", "brs_before": "brs_score_before"}
    for field, value in expected.items():
        compare(row[field], value, f"{key}.{field}", aliases.get(field, field))
    knowledge = row["knowledge"]
    require(knowledge.keys() == cloud["knowledge"].keys(), key + ".libraries")
    for lib, node in (("A", "node_cases"), ("B", "node_parse"), ("C", "node_scope")):
        if lib in knowledge:
            cards = knowledge[lib]["accepted"]
            valid = runner.nodes[node].__globals__["CATALOG"]
            require(len(cards) == len(set(cards)) == 5 and set(cards) <= valid.keys(), key + lib)
            compare(knowledge[lib], {"hits": 5, "accepted": cards}, key + lib)
    receipts = []
    if cloud["rounds"]:
        plans = confirm_attack(attack, query, cloud)
        history = confirm_cloud(cloud, attack, plans)
        for i, (tool, params, result, plan, number) in enumerate(checks(attack, cloud, history), 1):
            computed = TOOLS[tool](params)
            compare(computed, result, key + "." + tool)
            receipts.append(
                {
                    "tool": tool,
                    "request_id": f"{row['trace']}-{i}",
                    "plan_id": plan,
                    "round": number,
                    "input_sha256": digest(params),
                    "output_sha256": digest(computed),
                    "status": "ok",
                    "source": "INDEPENDENT_MCP",
                    "version": "1.5.2",
                }
            )
    compare(row["receipts"], receipts, key + ".receipts")
    return {
        "id": key,
        "name": TITLES[key],
        "group": outcome(cloud),
        "input": query["request"],
        "state": query.get("synthetic_state"),
        "report": {**{k: cloud[k] for k in FIELDS if k in cloud}, "knowledge": knowledge},
        "record": row,
    }


def audit(data):
    require(data.keys() == TITLES.keys(), "case set")
    for field in ("trace", "execution_id_sha256", "response_sha256", "archive_sha256"):
        require(len({item[field] for item in data.values()}) == len(data), field)
    require(digest(data) == FINGERPRINT, "archive digest")
    SnapshotTests.setUpClass()
    runner = SnapshotTests()
    rows = [reproduce(key, data[key], runner) for key in TITLES]
    return {
        "counts": {"cases": len(rows), "calls": sum(len(r["record"]["receipts"]) for r in rows)},
        "rows": rows,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Replay the five archived AgentArts integrations offline"
    )
    parser.add_argument("--html", type=Path)
    args = parser.parse_args()
    if args.html and args.html.suffix.lower() != ".html":
        parser.error("Use an .html destination")
    result = audit(json.loads(ARCHIVE.read_text(encoding="utf-8")))
    if args.html:
        page = render(result)
        try:
            with args.html.open("x", encoding="utf-8") as target:
                target.write(page)
        except FileExistsError:
            parser.error("Destination already exists. Choose a new file.")
    print(json.dumps({"version": "1.5.2", "offline": True, **result["counts"]}))


if __name__ == "__main__":
    main()
