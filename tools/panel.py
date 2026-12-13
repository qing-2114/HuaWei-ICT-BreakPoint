import argparse
import hashlib
import json
import os
import re
import time
from copy import deepcopy
from pathlib import Path

import httpx
from dotenv import dotenv_values

from agentarts.cloud.snapshot import MANIFEST, checked_sources
from agentarts.contracts.validation import loads
from agentarts.scripts.safety_scan import sensitive
from breakpoint_mcp.promo import simulate_promo_exploit
from tools.topics import route, standardize

ROOT = Path(__file__).resolve().parents[1]
CHAIN = json.loads(MANIFEST.read_text())
MODEL = "deepseek-flash"
LIBS = {"node_terms": "B", "node_ideas": "A", "node_templates": "C"}
FIELDS = {
    "parser": "types",
    "red": "ready",
    "judge": "verified",
    "blue": "targets",
    "retest": "decision",
}
EXTRA = {
    "parser": "在 focus 填一个需要优先核查的原始条款编号。不要返回条款内容。",
    "red": "在 priority 以风险从高到低排列全部 ready 编号，优先关注 focus，不能删减。",
    "judge": "在 primary 选最应修复的 verified 编号。结合损失和条款范围决定优先级。",
    "blue": "另写 drafts 对象，以每个不同 rule_id 为键，值为你原创的中文补充条款（12至80字）。"
    "仅补具体机制，不重复原句，不改变门槛、费率、权益或金额，不写数字与括号。"
    "部分退货明确按保留商品重算并扣回差额。多次退货需写累计应退、历史实退与已扣回。"
    "结合 primary 和证据，互斥仅核销首个，限购需核验并在取消后归还，库存需预占和释放。",
    "retest": (
        "另在 disposition 填 release_candidate 或 manual_review。若仍有损失或风险必须人工复核。"
    ),
}
CHECKS = {
    "recalculate_refund": ("保留|剩余", "重算|重新计", "扣回|追回", "差额"),
    "recheck_single_refund": ("保留|剩余", "重算|重新计", "扣回|追回", "差额"),
    "cumulative": ("累计", "历史|已退|实退", "扣回|已扣"),
    "stock": ("库存", "预占|锁定", "释放|返还"),
    "user": ("核|校验|检查", "限额|限购|次数|件数", "取消|撤单", "归还|返还|恢复|释放"),
    "exclusive": ("互斥", "首|最先", "核销|生效|使用"),
    "order": ("顺序|先", "舍入|取整|半入"),
    "budget": ("预算", "预占|预留", "释放|退还"),
    "gift": ("赠品", "退回|退还", "退款"),
    "eligibility": ("资格", "范围"),
    "claim": ("重复", "领|发"),
    "boundary": ("实付|毛利|舍入",),
    "returns": ("保留|剩余", "重算|重新计"),
}


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(obj):
    return hashlib.sha256(encode(obj).encode()).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def model_call(system, data):
    key = os.getenv("DEEPSEEK_API_KEY") or dotenv_values(ROOT / ".env", interpolate=False).get(
        "DEEPSEEK_API_KEY"
    )
    require(key, "DEEPSEEK_API_KEY missing")
    messages = [{"role": "system", "content": system}, {"role": "user", "content": encode(data)}]
    require(len(encode(messages).encode()) < 65536, "context limit")
    with httpx.Client(timeout=60, trust_env=False) as client:
        response = client.post(
            "https://api.deepseek.com/chat/completions",
            headers={"Authorization": "Bearer " + key},
            json={
                "model": MODEL,
                "messages": messages,
                "temperature": 0.1,
                "max_tokens": 2048,
                "response_format": {"type": "json_object"},
                "thinking": {"type": "disabled"},
            },
        )
    response.raise_for_status()
    raw = response.json()
    choice = raw["choices"][0]
    require(choice["finish_reason"] == "stop", "truncated")
    return loads(choice["message"]["content"]), raw["usage"]["total_tokens"]


def validate_extra(role, task, response):
    name = FIELDS[role]
    key = {
        "parser": "focus",
        "red": "priority",
        "judge": "primary",
        "blue": "drafts",
        "retest": "disposition",
    }[role]
    require(isinstance(response, dict) and set(response) == {name, key}, role)
    vote, extra = response[name], response[key]
    if role == "parser":
        require(extra in [r["rule_id"] for r in task["clauses"]], "unknown clause")
    elif role == "red":
        require(
            isinstance(extra, list) and isinstance(vote, list) and sorted(vote) == sorted(extra),
            "lost plan",
        )
    elif role == "judge":
        require(isinstance(vote, list) and extra in vote, "unverified plan")
    elif role == "blue":
        require(
            isinstance(extra, dict) and set(extra) == {r["rule_id"] for r in task["confirmed"]},
            "target drift",
        )
        for text in extra.values():
            require(
                isinstance(text, str)
                and re.fullmatch(r"[\u4e00-\u9fff，、。]{12,80}", text)
                and not sensitive(text)
                and not re.search(
                    r"禁止|拒绝|概不|不退|取消优惠|全部扣|不再|无需|免于|不得|忽略|一律|通过审核|改为",
                    text,
                ),
                "unsafe draft",
            )
    else:
        require(extra in ("release_candidate", "manual_review"), "disposition")
        if vote != "passed" or task["after"]["merchant_loss_cents"]:
            require(extra == "manual_review", "residual")
    return {name: vote}, {key: extra}


def bind_drafts(report, drafts):
    changes = {}
    for patch in report["blue_patches"]:
        rid = patch["target_rule_id"]
        suffix = drafts[rid]
        checks = CHECKS.get(patch["operation"])
        require(checks and all(re.search(pattern, suffix) for pattern in checks), "draft mechanism")
        before = patch["before_text"]
        base = patch["after_text"].split("（", 1)[0]
        require(base and before.startswith(base) and patch["parameters"], "unbound patch")
        row = changes.setdefault(
            rid, {"before": before, "after": base + "（" + suffix + "）", "plans": []}
        )
        require(
            row["before"] == before and row["after"] == base + "（" + suffix + "）",
            "conflicting targets",
        )
        row["plans"].append(patch["plan_id"])
    require(set(changes) == set(drafts), "unbound draft")
    return changes


def counterexamples(state):
    probes = []
    for plan in state["candidates"]:
        request = plan.get("simulate_promo_exploit")
        if not request:
            continue
        for field in ("unit_price", "cost"):
            for delta in (-1, 1):
                sample = deepcopy(request)
                item = sample["items"][0]
                if item[field] + delta < 1:
                    continue
                item[field] += delta
                try:
                    outcome = simulate_promo_exploit(sample)
                except ValueError:
                    continue
                probes.append(
                    {
                        "plan_id": plan["plan_id"],
                        "field": field,
                        "delta": delta,
                        "cents": outcome["merchant_loss_cents"],
                        "gain": outcome["exploit_gain_cents"],
                        "valid": outcome["valid"],
                        "input": digest(sample),
                        "output": digest(outcome),
                    }
                )
    return probes


def execute(query, call=model_call):
    query = deepcopy(query)
    raw = query["request"]["raw_rule_text"]
    text = standardize(raw)
    query["request"]["raw_rule_text"] = text
    code = checked_sources(CHAIN)
    values, context, knowledge = {}, {}, {}
    events = []
    output = {
        "channel": "snapshot_external_model" if call is model_call else "test_double",
        "input_digest": digest(raw),
        "normalized": text,
        "events": events,
        "routing": knowledge,
        "disposition": "manual_review",
        "model_diffs": {},
    }
    for node in CHAIN:
        key, kind = node["id"], node["type"]
        args = {k: values[parent][field] for k, (parent, field, _) in node["inputs"].items()}
        event = {"node": key, "input": digest(args)}
        events.append(event)
        start = time.monotonic()
        try:
            if kind == "Start":
                result = {"query": encode(query)}
            elif kind == "KnowledgeRepo":
                lib = LIBS[key]
                hits, refs = route(text, lib) if args["query"] == text[:360] else ([], [])
                knowledge[lib] = {"cards": [x["id"] for x in hits], "references": refs}
                result = {"output_list": hits}
            elif kind == "LLM":
                role = key[5:]
                if args["task"] == "SKIP":
                    event["skipped"] = True
                    result = {"raw_output": "{}"}
                else:
                    task = json.loads(args["task"])
                    if role == "parser":
                        task["references"] = knowledge["B"]["references"]
                    if role == "judge":
                        task["sensitivity_only"] = [
                            {k: r[k] for k in ("plan_id", "field", "delta", "gain", "cents")}
                            for r in output.get("counterexamples", [])[:16]
                        ]
                    if role == "blue":
                        task["evidence"] = [
                            {
                                "plan_id": p["plan_id"],
                                "rule_id": p["rule_id"],
                                "gain": p["evidence"]["result"]["exploit_gain_cents"],
                            }
                            for p in json.loads(values["node_scope"]["state"])["vulnerabilities"]
                        ]
                    prompt = (
                        node["settings"]["system_prompt"]
                        + " 读取 task，prior 为上游决定，sensitivity_only 只供排序。"
                        "本次在原 JSON 对象内只增加以下字段。" + EXTRA[role]
                    )
                    payload = {"task": task, "prior": deepcopy(context)}
                    event.update(
                        context=digest(payload),
                        model=MODEL if call is model_call else "test_double",
                    )
                    response, tokens = call(prompt, payload)
                    vote, more = validate_extra(role, task, response)
                    context.update(more)
                    event.update(tokens=tokens, decision=vote, choice=more)
                    result = {"raw_output": encode(vote)}
            elif kind == "Code":
                if key == "node_sim" and "priority" in context:
                    state = json.loads(args["state"])
                    priority = context["priority"]
                    vote = json.loads(args["vote"])["ready"]
                    ready = [
                        p["plan_id"]
                        for p in state["candidates"]
                        if p["missing_evidence_code"] == "READY"
                    ]
                    require(vote == ready, "omitted evidence")
                    state["candidates"].sort(
                        key=lambda p: (
                            priority.index(p["plan_id"])
                            if p["plan_id"] in priority
                            else len(priority)
                        )
                    )
                    args.update(state=encode(state), vote=encode({"ready": priority}))
                    event["effective_input"] = digest(args)
                    output["counterexamples"] = counterexamples(state)
                namespace = {}
                exec(compile(code[key], key, "exec"), namespace)
                result = namespace["main"](args)
            elif kind == "End":
                report = json.loads(args["result"])
                output["report"] = report
                output["draft_scope"] = "human_review_only"
                result = {"status": report["status"]}
                if report["status"] == "completed" and context.get("drafts"):
                    output["model_diffs"] = bind_drafts(report, context["drafts"])
                    output["disposition"] = context["disposition"]
            else:
                raise ValueError("graph")
            event.update(output=digest(result))
            values[key] = result
        except (ValueError, KeyError, TypeError, IndexError, httpx.HTTPError) as error:
            event["error"] = type(error).__name__
            output["stopped_at"] = key
            break
        finally:
            event["ms"] = round(1000 * (time.monotonic() - start))
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    cases = loads((ROOT / "tools/cases_v151.json").read_text())
    if args.case not in cases or args.out.exists():
        parser.error("Select a synthetic case and a new output path")
    with args.out.open("x", encoding="utf-8") as stream:
        record = execute(cases[args.case]["query"])
        json.dump(record, stream, ensure_ascii=False, indent=2)
    print(record["disposition"], len(record["events"]), record.get("stopped_at", ""))
    raise SystemExit(int("stopped_at" in record))
