import json
from collections import Counter
from copy import deepcopy
from pathlib import Path

from agentarts.cloud.snapshot import MANIFEST, checked_sources
from agentarts.knowledge.search import content, load_cards
from tools.panel import counterexamples, encode, require
from tools.topics import SOURCES, route, standardize

QUERIES = {
    "凑单后分批退回": "A03 B03 C03",
    "会员８．７５折": "A01 B01 B02 C02",
    "赠品与优惠券同享": "A02 A04 B02 C01",
    "买赠券二选一": "A02 A04 B02 C01",
    "活动资金池熔断": "A05 B04 C05",
    "同一账号限领一次": "A06 B04 C04",
    "实付临界值": "A07",
    "逐步舍入": "A07 C02",
    "平台规则来源": "B05",
    "先打折后核对门槛": "A01 A07 B01 B02 C02",
    "东券部分退货": "A02 A03 B02 B03 C01 C03",
    "": "",
    "会员服务时间": "",
    "海洋潮汐": "",
    "优惠说明书": "",
}
VARIANTS = {
    "01+04": "满３００．００元立减５０元，会员享８．８折，可叠加直播券，支持部分退货。",
    "05": "满300元减50元、会员88折、直播券40元；支持多次退货。",
    "08+12": "满 300 元减 50 元，会员享88折；每位用户限购5件；活动库存限量。",
    "03": "满300减50；优惠券40元、优惠券30元；多券互斥。",
    "18_8.75_0": "会员享８．７５折；会员享８．７５折；舍入边界。",
}


def audit():
    rows = []
    sources = set()
    controls = Counter()
    for text, expected in QUERIES.items():
        for lib, other in zip("ABC", "BCA", strict=True):
            hits, refs = route(text, lib)
            sources.update(r["ref"] for r in refs)
            ids = sorted(h["id"] for h in hits)
            require(ids == sorted(k for k in expected.split() if k.startswith(lib)), text + lib)
            rows.append({"query": text, "library": lib, "ids": ids})
            alien = [{"id": c["id"], "content": content(c)} for c in load_cards(other)]
            for name, values in {
                "cross": alien,
                "empty": [],
                "edited": [dict(h, content=h["content"] + "!") for h in hits],
                "label": [dict(h, kb_type=other) for h in hits],
            }.items():
                if not values and name != "empty":
                    continue
                require(route(text, lib, values) == ([], []), name)
                controls[name] += 1
            require(route(text, lib, hits + hits)[0] == hits, "duplicate")
    require(sources == {r[0] for r in SOURCES}, "source coverage")
    chain = json.loads(MANIFEST.read_text())
    code = checked_sources(chain)
    funcs = {}
    for key in ("node_guard", "node_parse", "node_plans"):
        ns = {}
        exec(compile(code[key], key, "exec"), ns)
        funcs[key] = ns["main"]
    cases = json.loads(Path(__file__).with_name("cases_v151.json").read_text())
    runs = {}
    for case, text in VARIANTS.items():

        def plan(raw, case=case):
            query = deepcopy(cases[case]["query"])
            query["request"]["raw_rule_text"] = raw
            state = funcs["node_guard"]({"payload": encode(query)})["state"]
            parser = json.loads(state)["parser"]
            state = funcs["node_parse"]({"state": state, "hits": []})["state"]
            vote = encode({"types": [c["type"] for c in parser["parsed_rules"]]})
            return json.loads(funcs["node_plans"]({"state": state, "vote": vote})["state"])

        actual = plan(standardize(text))
        base = plan(cases[case]["query"]["request"]["raw_rule_text"])
        require(actual["status"] == "running" and actual["candidates"] == base["candidates"], case)
        probes = counterexamples(actual)
        require(probes and probes == counterexamples(actual), case)
        runs[case] = {
            "normalized": standardize(text),
            "plans": len(actual["candidates"]),
            "probes": probes,
        }
    return {
        "route_checks": len(rows),
        "hits": rows,
        "controls": dict(controls),
        "sources": sorted(sources),
        "local_cases": runs,
        "sensitivity_checks": sum(len(r["probes"]) for r in runs.values()),
    }


if __name__ == "__main__":
    print(json.dumps(audit(), ensure_ascii=False, indent=2))
