import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from agentarts.tests.test_cloud import SnapshotTests
from breakpoint_mcp.promo import simulate_promo_exploit, verify_rule_patch
from breakpoint_mcp.risk import calculate_risk_metrics, estimate_financial_exposure

ARCHIVE_VERSION = "1.5.1"
CASES = json.loads(Path(__file__).with_name("cases_v151.json").read_text(encoding="utf-8"))
TOOLS = {
    "simulate_promo_exploit": simulate_promo_exploit,
    "estimate_financial_exposure": estimate_financial_exposure,
    "verify_rule_patch": verify_rule_patch,
    "calculate_risk_metrics": calculate_risk_metrics,
    "risk_after": calculate_risk_metrics,
}
METRICS = {
    "ux_preservation_score",
    "exposure_reduction_rate",
    "brs_score_before",
    "brs_score_after",
    "financial_exposure_score",
    "exploitability_score",
    "impact_scope_score",
    "evidence_confidence_score",
    "brs_score",
    "brs",
    "ux",
    "after_brs",
}


def require(ok, path):
    if not ok:
        raise ValueError(path)


def compare(actual, expected, path, field=""):
    if field in METRICS and type(actual) is int and type(expected) is float:
        require(actual == expected, path)
        return
    require(type(actual) is type(expected), path)
    if isinstance(expected, dict):
        require(actual.keys() == expected.keys(), path + ".keys")
        for key, value in expected.items():
            compare(actual[key], value, f"{path}.{key}", key)
    elif isinstance(expected, list):
        require(len(actual) == len(expected), path + ".length")
        for index, value in enumerate(expected):
            compare(actual[index], value, f"{path}[{index}]")
    else:
        require(actual == expected, path)


def summary(out):
    ran = bool(out["rounds"])
    code = (out["error"] or {}).get("code")
    result = {
        "status": "completed" if ran else out["status"],
        "error": None if ran else code,
        "confirmed": [v["plan_id"] for v in out["vulnerabilities"]],
        "candidate_count": len(out["candidates"]),
        "brs": out["brs_score_before"],
        "peak": out.get("max_loss_before_cents"),
    }
    if ran:
        result.update(
            retest=out["retest_status"],
            terminal_code=code,
            rounds=len(out["rounds"]),
            ux=out["ux_preservation_score"],
            residual=[v["plan_id"] for v in out["remaining_vulnerabilities"]],
            after_peak=out["max_loss_after_cents"],
            after_brs=out["brs_score_after"],
            after_loss=out["merchant_loss_after_cents"],
        )
    return result


def replay(runner, key):
    case = CASES[key]
    out = runner.replay(json.dumps(case["query"], ensure_ascii=False))
    target = case["summary"]
    compare(summary(out), target, key)
    expected_status = "needs_review" if target.get("retest") == "failed" else target["status"]
    compare(out["status"], expected_status, key + ".status")
    compare(out["retest_status"], target.get("retest", "not_run"), key + ".retest_status")
    return out


def check_trial(row, key, expected, runner):
    case = CASES[key]
    compare(row["query"], case["query"], key + ".query")
    compare(row["bridge"], case["summary"], key + ".bridge")
    output = row["output"]
    knowledge = output["knowledge"]
    compare(output, {**expected, "knowledge": knowledge}, key + ".canvas")
    require(knowledge.keys() == expected["knowledge"].keys(), key + ".libraries")
    for lib, node in (("A", "node_cases"), ("B", "node_parse"), ("C", "node_scope")):
        if lib not in knowledge:
            continue
        catalog = runner.nodes[node].__globals__["CATALOG"]
        cards = knowledge[lib]["accepted"]
        require(isinstance(cards, list) and len(set(cards)) == len(cards) == 5, key + "." + lib)
        require(set(cards) <= catalog.keys(), key + "." + lib)
        compare(knowledge[lib], {"hits": 5, "accepted": cards}, key + "." + lib)


def compact(result):
    return {k: v for k, v in result.items() if k != "calculation_trace"}


def check_console(key, out, evidence):
    report = evidence["reports"][key]
    for row in (report["response"], evidence["remote"]["cases"][key]):
        compare(row["observed"], CASES[key]["summary"], key + ".console")
        require(row["source"] == "LOCAL_REAL_MCP", key + ".source")
        require(row["can_retest"] is bool(out["rounds"]), key + ".can_retest")
    details = report["details"]
    proofs = {}
    for finding in out["vulnerabilities"]:
        proof = finding["evidence"]
        proofs[finding["plan_id"]] = {
            "input": proof["request"],
            "output": compact(proof["result"]),
            "source": "LOCAL_REAL_MCP",
            "tool": proof["tool"],
            "tool_version": "0.1.0",
        }
    compare(details["proofs"], proofs, key + ".proofs")
    rounds = [
        {
            r["plan_id"]: {k: compact(r[k]) for k in ("simulation", "verification")}
            for r in group["results"]
        }
        for group in out["rounds"]
    ]
    compare(details["rounds"], rounds, key + ".rounds")
    for field in ("plan_id", "rule_id", "steps", "missing_evidence_code"):
        compare(
            [x[field] for x in details["candidates"]],
            [x[field] for x in out["candidates"]],
            key + ".candidates." + field,
        )


def tool_inputs(main):
    params = dict(main["exposure_summary"]["simulation_parameters"])
    params.pop("exploit_success_rate_assumption")
    inputs = {
        "simulate_promo_exploit": main["vulnerabilities"][0]["evidence"]["request"],
        "verify_rule_patch": main["rounds"][0]["results"][0]["verification_input"],
        "estimate_financial_exposure": params,
    }
    for stage, name in (("before", "calculate_risk_metrics"), ("after", "risk_after")):
        scores = main["brs_components_" + stage]
        inputs[name] = {
            "financial_exposure_score": scores["exposure"],
            "exploitability_score": scores["exploitability"],
            "impact_scope_score": scores["impact"],
            "evidence_confidence_score": scores["confidence"],
            "loss_before_cents": main["max_loss_before_cents"],
            "loss_after_cents": main["max_loss_after_cents"],
        }
    return inputs


def ordered_trials(trials, workflow, key):
    previous = datetime.fromisoformat(workflow["saved"])
    published = datetime.fromisoformat(workflow["published"])
    for n in range(CASES[key]["reruns"] + 1):
        trial = trials[key + "+" * n]
        start = datetime.fromisoformat(trial["started_at"])
        end = datetime.fromisoformat(trial["recorded"])
        require(previous <= start < end <= published, key + ".trial_time")
        previous = end
        yield trial


def audit(trials, evidence):
    require(evidence["release"] == ARCHIVE_VERSION == evidence["version"]["release"], "release")
    require(evidence["image"] == f"breakpoint:v{ARCHIVE_VERSION}", "image")
    require(evidence["workflow"]["deployed"] is False, "expected pre-deployment archive")
    for rows in (evidence["reports"], evidence["remote"]["cases"], evidence["local"]):
        require(rows.keys() == CASES.keys(), "case set")
    ids = {k + "+" * n for k, c in CASES.items() for n in range(c["reruns"] + 1)}
    require(trials.keys() == ids, "trial set")
    require(evidence["mcp"].keys() == TOOLS.keys(), "tool set")
    SnapshotTests.setUpClass()
    runner = SnapshotTests()
    inputs = tool_inputs(replay(runner, "01+04"))
    for name, tool in TOOLS.items():
        receipt = evidence["mcp"][name]
        compare(receipt["input"], inputs[name], f"mcp.{name}.input")
        result = tool(inputs[name])
        for field in ("expected", "observed"):
            compare(receipt[field], result, f"mcp.{name}.{field}")
    counts = Counter()
    for key, case in CASES.items():
        expected = replay(runner, key)
        expected["release_version"] = ARCHIVE_VERSION
        local = evidence["local"][key]
        compare(local["query"], case["query"], key + ".local_input")
        compare(local["local"], case["summary"], key + ".local_output")
        terminal = [
            expected["status"],
            expected["retest_status"],
            (expected["error"] or {}).get("code"),
        ]
        compare(local["replay_bridge"], {**case["summary"], "canvas": terminal}, key + ".replay")
        check_console(key, expected, evidence)
        for n, trial in enumerate(ordered_trials(trials, evidence["workflow"], key)):
            check_trial(trial, key, expected, runner)
            counts["reruns" if n else "first"] += 1
        counts[(expected["error"] or {}).get("code", "passed")] += 1
        counts["rounds"] += len(expected["rounds"])
        counts["results"] += sum(len(g["results"]) for g in expected["rounds"])
        counts["verified"] += len(expected["vulnerabilities"])
        counts["candidates"] += len(expected["candidates"])
    for name in ("first", "reruns"):
        compare(evidence[name], counts[name], name)
    compare(evidence["trial_count"], len(ids), "trial_count")
    return dict(counts)


def verified_archive(archive, dist):
    manifest = Path(__file__).with_name("v1.5.1.sha256").read_text(encoding="utf-8")
    data = {}
    for line in manifest.splitlines():
        digest, name = line.split("  ")
        raw = (archive / name).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == digest, name)
        data[name] = raw
    evidence = json.loads(data["v1.5.1-云端验收证据.json"])
    raw = data["v1.5.1-画布逐计划原文.json"]
    require(hashlib.sha256(raw).hexdigest() == evidence["workflow_results_sha256"], "digest")
    assets = {
        p.relative_to(dist).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in dist.rglob("*")
        if p.is_file() and p.suffix in {".html", ".css", ".js"}
    }
    compare(assets, {k: v["sha256"] for k, v in evidence["assets"].items()}, "frontend")
    trials = json.loads(raw)
    counts = audit(trials, evidence)
    return trials, counts, data["v1.5.1-验收矩阵.md"].decode("utf-8")


def verify_files(archive, dist):
    return verified_archive(archive, dist)[1]


def main():
    parser = argparse.ArgumentParser(description="Offline comparison of v1.5.1 trial receipts")
    parser.add_argument("archive", type=Path)
    parser.add_argument(
        "--dist",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "frontend/dist",
        help="original v1.5.1 frontend build",
    )
    args = parser.parse_args()
    try:
        counts = verify_files(args.archive, args.dist)
    except ValueError as exc:
        parser.error(f"Archive mismatch at {exc}")
    except (OSError, KeyError, TypeError, AttributeError, IndexError) as exc:
        parser.error(f"Archive mismatch ({type(exc).__name__})")
    print(json.dumps({"scope": "pre-publication", "production_verified": False, **counts}))


if __name__ == "__main__":
    main()
