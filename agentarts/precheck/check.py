import argparse
import json
from pathlib import Path

KEYS = {
    "status",
    "parsed_rules",
    "missing_fields",
    "assumptions",
    "candidates",
    "vulnerabilities",
    "blue_patches",
    "retest_status",
    "reason",
}
TYPES = {"threshold_off", "member_rate", "coupon", "refund", "limit", "budget", "other"}
MISSING = {"stacking_policy", "stacking_order", "refund_recalculation", "user_limit", "budget_cap"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def text(value):
    return isinstance(value, str) and bool(value.strip())


def check(case, query, result):
    require(isinstance(result, dict) and set(result) == KEYS, "输出字段不匹配")
    for key in KEYS - {"status", "reason", "retest_status"}:
        require(isinstance(result[key], list), f"{key} 应为数组")
    for key in ("assumptions", "vulnerabilities", "blue_patches"):
        require(result[key] == [], f"预检阶段 {key} 应为空")
    require(result["retest_status"] == "not_run", "预检阶段不能声称已复测")
    rules, gaps, tests = (result[k] for k in ("parsed_rules", "missing_fields", "candidates"))
    if case == "invalid":
        require(
            (result["status"], result["reason"]) == ("failed", "NO_PROMO_RULE"), "无效输入应拒绝"
        )
        require(not (rules or tests or gaps), "无效输入应返回空集合")
        return
    require(
        (result["status"], result["reason"]) == ("needs_review", "MCP_NOT_CONNECTED"),
        "缺少证据，应交复核",
    )
    require(rules and len(tests) <= 3, "缺少规则或候选测试过多")
    require(all(text(x) and x in MISSING for x in gaps), "未知缺项")
    if case == "mixed":
        require({"stacking_order", "refund_recalculation"} <= set(gaps) and tests, "遗漏关键待查项")
    if case == "explicit":
        require(not gaps, "已声明条件被标为缺失")
    ids, pos = set(), 0
    for index, rule in enumerate(rules, 1):
        require(isinstance(rule, dict) and set(rule) == {"rule_id", "type", "text"}, "规则字段错误")
        require(rule["rule_id"] == f"R{index}" and rule["type"] in TYPES, "编号或类型错误")
        require(text(rule["text"]) and query.find(rule["text"], pos) >= 0, "原文不符或顺序错误")
        pos = query.index(rule["text"], pos) + len(rule["text"])
        ids.add(rule["rule_id"])
    for test in tests:
        require(
            isinstance(test, dict) and set(test) == {"rule_ids", "question", "steps", "status"},
            "测试字段错误",
        )
        refs, steps = test["rule_ids"], test["steps"]
        require(test["status"] == "unverified" and text(test["question"]), "候选状态或问题错误")
        require(isinstance(refs, list) and refs and set(refs) <= ids, "无效规则引用")
        require(
            isinstance(steps, list) and len(steps) >= 2 and all(map(text, steps)), "缺少对照步骤"
        )


if __name__ == "__main__":
    runs = json.loads(Path(__file__).with_name("runs.json").read_text(encoding="utf-8"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=["mixed", "invalid", "explicit"])
    parser.add_argument("--output", type=Path, help="同一输入的新一轮最终输出 JSON 文件")
    args = parser.parse_args()
    if args.output and not args.case:
        parser.error("--output 需要 --case")
    require(
        sorted(r["case"] for r in runs) == ["explicit", "invalid", "mixed"], "缺少案例或案例重复"
    )
    for run in runs:
        name = run["case"]
        if args.case and args.case != name:
            continue
        output = (
            json.loads(args.output.read_text(encoding="utf-8")) if args.output else run["output"]
        )
        check(name, run["query"], output)
        print(f"{name} OK")
