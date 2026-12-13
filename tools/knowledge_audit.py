import argparse
import hashlib
import json
import re
from pathlib import Path

from agentarts.cloud.snapshot import project
from agentarts.knowledge.search import canonical, content, load_cards
from agentarts.tests.test_cloud import CHAIN, SnapshotTests, mock_vote
from tools.receipt_audit import CASES, require, verified_archive

LIBRARIES = {
    "node_ideas": ("A", "BreakPoint-A-攻击假设"),
    "node_terms": ("B", "BreakPoint-B-规则术语"),
    "node_templates": ("C", "BreakPoint-C-补丁模板"),
}
ROLES = {
    "node_parser": ("B", "terms"),
    "node_red": ("A", "cards"),
    "node_judge": ("B", "terms"),
    "node_blue": ("C", "templates"),
}
TOPICS = {
    "01+04": ["A03", "B03", "C03"],
    "02": ["A01", "B02", "C02"],
    "03": ["A02", "B02", "C01"],
    "05": ["A03", "B03", "C03"],
    "07": ["A04"],
    "08": ["A06", "B04", "C04"],
    "11": ["A05", "B04", "C05"],
    "16": ["A07"],
    "18_88_0": ["A07", "C02"],
}
GRAPH_SHA256 = "0803159500fd97a00130d28972aa2419dd55f5c9300cd5f2622c05a3f3493c03"
EXPORT_SHA256 = "25f0f08f9e14f96a9558ddaea66d8d47df1a8fed0cbc8b6dd7f2c2d919911900"


def bindings(nodes, *, model_name="glm.5.2-arkts-spark"):
    repos = set()
    deployments = set()
    require(set(nodes) == {n["id"] for n in CHAIN}, "node set")
    for node, (_, name) in LIBRARIES.items():
        links = nodes[node]["repos"]
        require(len(links) == 1 and links[0]["name"] == name, node)
        rid = links[0]["id"]
        require(isinstance(rid, str) and rid.strip() and rid not in repos, node)
        repos.add(rid)
    for node in (*ROLES, "node_retest"):
        model = nodes[node]["model"]
        require(model["model_name"] == model_name and model["model_type"] == "LLM", node)
        deployment = model["model_deployment_id"]
        require(isinstance(deployment, str) and deployment.strip(), node)
        deployments.add(deployment)
    require(len(deployments) == 1, "model deployment")
    return {"libraries": len(repos), "roles": len(ROLES) + 1, "model_deployments": len(deployments)}


def check_candidate(path):
    dsl = json.loads(path.read_bytes().splitlines()[-1])["dsl"]
    require(project(dsl) == CHAIN, "business graph")
    configs = {node["id"]: node.get("configs", {}) for node in dsl["nodes"]}
    return check_flash(configs)


def check_flash(configs):
    result = bindings(configs, model_name="deepseek-flash")
    identities = set()
    for key in (*ROLES, "node_retest"):
        config = configs[key]
        require(config.get("enable_thinking") is True, key)
        model = config["model"]
        pair = (model.get("model_id"), model.get("auth_id"))
        require(all(isinstance(v, str) and v.strip() for v in pair), key)
        identities.add(pair)
    require(len(identities) == 1, "model identity")
    return result


def check_export(path):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == EXPORT_SHA256, "v1.5.1 export digest")
    dsl = json.loads(raw.splitlines()[-1])["dsl"]
    graph = json.dumps(project(dsl), sort_keys=True).encode()
    require(hashlib.sha256(graph).hexdigest() == GRAPH_SHA256, "business graph")
    return bindings({node["id"]: node.get("configs", {}) for node in dsl["nodes"]})


def catalog():
    return {
        card["id"]: {"content": content(card)}
        for kb, _ in LIBRARIES.values()
        for card in load_cards(kb)
    }


TOPIC_RULES = (
    (r"满[0-9.]*减|会员|计价|顺序|折扣", ("A01", "B02", "C02")),
    (r"券|互斥|叠加", ("A02", "B02", "C01")),
    (r"退货|退款|扣回|退回|凑单", ("A03", "B03", "C03")),
    (r"赠品|赠送|满赠", ("A04",)),
    (r"预算|熔断", ("A05", "B04", "C05")),
    (r"限购|限用|限次|限领|每人", ("A06", "B04", "C04")),
    (r"门槛|边界|舍入|零元|实付|毛利", ("A07",)),
    (r"舍入|取整", ("C02",)),
    (r"外部参考|法规|法务|平台规则", ("B05",)),
)


def relevant_ids(text):
    text = canonical(text)
    selected = {"B01"}
    for pattern, ids in TOPIC_RULES:
        if re.search(pattern, text):
            selected.update(ids)
    return selected


def trace(runner, query, hits, *, filter_topics=False):
    values = {}
    sent = {}
    allowed = relevant_ids(query["request"]["raw_rule_text"])
    for node in CHAIN:
        key, kind = node["id"], node["type"]
        args = {k: values[parent][field] for k, (parent, field, _) in node["inputs"].items()}
        if kind == "Start":
            result = {"query": json.dumps(query, ensure_ascii=False)}
        elif kind == "KnowledgeRepo":
            result = {"output_list": hits[LIBRARIES[key][0]]}
        elif kind == "Code":
            result = runner.nodes[key](args)
        elif kind == "LLM":
            task = args["task"]
            if task != "SKIP" and key in ROLES:
                _, field = ROLES[key]
                obj = json.loads(task)
                if filter_topics:
                    obj[field] = {cid: value for cid, value in obj[field].items() if cid in allowed}
                    task = json.dumps(obj, ensure_ascii=False)
                sent[key] = sorted(obj[field])
            result = {"raw_output": json.dumps(mock_vote(key, task))}
        elif kind == "End":
            report = json.loads(args["result"])
            return {
                "knowledge": report["knowledge"],
                "delivered": sent,
                "terminal": [report["status"], report["retest_status"]],
            }
        else:
            raise ValueError("unknown node")
        values[key] = result
    raise ValueError("missing end")


def controls(runner, cards):
    cases = {
        "empty": {kb: [] for kb in "ABC"},
        "unrelated": {kb: [{"content": "海洋潮汐与月相"}] for kb in "ABC"},
        "cross_library": {
            kb: [cards[other + "03"]] for kb, other in zip("ABC", "BCA", strict=True)
        },
        "duplicate": {kb: [cards[kb + "03"]] * 2 for kb in "ABC"},
        "off_topic": {kb: [cards[kb + "05"]] for kb in "ABC"},
        "refund": {kb: [cards[kb + "03"]] for kb in "ABC"},
    }
    query = CASES["01+04"]["query"]
    return {
        k: {
            "baseline": trace(runner, query, v),
            "filtered": trace(runner, query, v, filter_topics=True),
        }
        for k, v in cases.items()
    }


def coverage(trials, runner, cards):
    result = {}
    for key, case in CASES.items():
        topics = TOPICS.get(key, [])
        knowledge = trials[key]["output"]["knowledge"]
        hits = {
            kb: [cards[cid] for cid in knowledge.get(kb, {}).get("accepted", [])] for kb in "ABC"
        }
        run = trace(runner, case["query"], hits)
        require(run["knowledge"] == knowledge, key + ".reconstruction")
        filtered = trace(runner, case["query"], hits, filter_topics=True)
        require(run["terminal"] == filtered["terminal"], key + ".terminal")
        expected_roles = {
            k
            for k in ROLES
            if trials[key]["output"]["role_checks"].get(k[5:].capitalize()) == "matched"
        }
        require(
            expected_roles == run["delivered"].keys() == filtered["delivered"].keys(),
            key + ".roles",
        )
        for role, (kb, _) in ROLES.items():
            if role not in run["delivered"]:
                continue
            require(run["delivered"][role] == sorted(knowledge[kb]["accepted"]), key + "." + role)
        result[key] = {
            "targets": topics,
            "missing": [cid for cid in topics if cid not in knowledge[cid[0]]["accepted"]],
            "missing_top3": [cid for cid in topics if cid not in knowledge[cid[0]]["accepted"][:3]],
            "missing_filtered": [
                cid for cid in topics if not any(cid in v for v in filtered["delivered"].values())
            ],
            "delivered": run["delivered"],
            "filtered": filtered["delivered"],
        }
    return result


def summarize(rows):
    totals = {}
    for name in ("targets", "missing", "missing_top3", "missing_filtered"):
        totals[name] = sum(len(row[name]) for row in rows.values())
    for name in ("delivered", "filtered"):
        totals[name] = sum(len(cards) for row in rows.values() for cards in row[name].values())
    return totals


def main():
    parser = argparse.ArgumentParser(
        description="Inspect v1.5.1 resource bindings and knowledge routing offline"
    )
    parser.add_argument("archive", type=Path)
    parser.add_argument("export", type=Path)
    parser.add_argument(
        "--dist",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "frontend/dist",
        help="original v1.5.1 frontend build",
    )
    args = parser.parse_args()
    evidence = check_export(args.export)
    trials, _, _ = verified_archive(args.archive, args.dist)
    cards = catalog()
    SnapshotTests.setUpClass()
    runner = SnapshotTests()
    rows = coverage(trials, runner, cards)
    report = {
        "scope": "offline routing replay",
        "bindings": evidence,
        "controls": controls(runner, cards),
        "coverage": rows,
        "summary": summarize(rows),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
