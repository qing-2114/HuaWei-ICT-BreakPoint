import argparse
import json
import re
from pathlib import Path

from tools.receipt_audit import CASES, require, verified_archive

HERE = Path(__file__).resolve().parent
FIELDS = [
    "scenario_id",
    "summary",
    "status",
    "error",
    "retest_status",
    "role_checks",
    "knowledge",
    "rounds",
    "brs_score_before",
    "brs_score_after",
    "brs_components_before",
    "brs_components_after",
    "max_loss_before_cents",
    "max_loss_after_cents",
    "hourly_loss_curve_before",
    "hourly_loss_curve_after",
    "exposure_reduction_rate",
    "refund_audit",
    "verification",
    "vulnerabilities",
    "candidates",
    "merchant_loss_before_cents",
    "merchant_loss_after_cents",
    "tool_trace",
    "parser",
]


def outcome(output):
    if output["status"] == "failed":
        return "reject"
    return {"passed": "pass", "failed": "fail", "not_run": "review"}[output["retest_status"]]


def make_payload(trials, counts, matrix):
    titles = dict(re.findall(r"^\| `([^`]+)` \| ([^|]+) \|", matrix, re.M))
    require(titles.keys() == CASES.keys(), "scenario names")
    rows = []
    for key, case in CASES.items():
        output = trials[key]["output"]
        rows.append(
            {
                "id": key,
                "name": titles[key],
                "group": outcome(output),
                "input": case["query"]["request"],
                "state": case["query"].get("synthetic_state"),
                "runs": [
                    trials[key + "+" * n]["started_at"][11:19] for n in range(case["reruns"] + 1)
                ],
                "report": {k: output[k] for k in FIELDS if k in output},
            }
        )
    return {"counts": counts, "rows": rows}


def render(payload):
    data = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    template = (HERE / "report.html").read_text(encoding="utf-8")
    return template.replace("__REPORT_DATA__", data.replace("<", "\\u003c"))


def main():
    parser = argparse.ArgumentParser(
        description="Generate an offline report from verified receipts"
    )
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--dist",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "frontend/dist",
        help="original v1.5.1 frontend build",
    )
    args = parser.parse_args()
    if args.output.suffix.lower() != ".html":
        parser.error("Use an .html destination")
    archive = verified_archive(args.archive, args.dist)
    page = render(make_payload(*archive))
    with args.output.open("x", encoding="utf-8") as target:
        target.write(page)


if __name__ == "__main__":
    main()
