import re
import unittest
from pathlib import Path

from agentarts.contracts.validation import loads, validate

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
GUIDE = (DOCS / "publish_and_handoff.md").read_text(encoding="utf-8")
TEMPLATE = (DOCS / "evidence/README.md").read_text(encoding="utf-8")


def read(name):
    return loads((ROOT / name).read_text(encoding="utf-8"))


class HandoffTests(unittest.TestCase):
    def test_relative_links_resolve_inside_agentarts(self):
        for directory, doc in ((DOCS, GUIDE), (DOCS / "evidence", TEMPLATE)):
            for url in re.findall(r"\]\(([^)]+)\)", doc):
                if not url.startswith("https://"):
                    target = (directory / url.split("#")[0]).resolve()
                    self.assertIn(ROOT, target.parents)
                    self.assertTrue(target.is_file(), url)

    def test_status_table_is_complete_and_matches_routing(self):
        rows = re.findall(r"^\| ([A-Z_]+) \| (failed|needs_review) \|", GUIDE, re.M)
        outcomes = read("workflow/workflow_spec.json")["outcomes"]
        self.assertCountEqual(
            rows,
            [(code, state) for state in ("failed", "needs_review") for code in outcomes[state]],
        )
        self.assertCountEqual(
            [code for code, _ in rows],
            read("contracts/breakpoint.schema.json")["$defs"]["error_code"]["enum"],
        )

    def test_samples_and_split_contracts(self):
        examples = read("contracts/examples/positive.json")
        names = ["workflow_input", "workflow_output"]
        for binding in read("workflow/workflow_spec.json")["fallback"].values():
            self.assertIn("POST " + binding["path"], GUIDE)
            names.extend((binding["input"], binding["output"]))
        for tool in read("workflow/mcp_binding.json")["tools"].values():
            names.extend((tool["input"], tool["output"]))
        for name in names:
            with self.subTest(sample=name):
                self.assertIn(name, GUIDE)
                validate(name, examples[name])

    def test_cloud_checks_match_receipts(self):
        checks = GUIDE.split("## Roxy 的发布核验单")[1].split("## 给清的联调包")[0]
        archive = loads((ROOT.parent / "tools/receipts_v152.json").read_text(encoding="utf-8"))
        count = sum(len(row["receipts"]) for row in archive.values())
        graph = read("cloud/workflow.json")
        self.assertIn(f"{len(graph)} 个节点", checks)
        self.assertIn(f"{count} 条回执", checks)
        self.assertIn("撤销临时生产部署", checks)
        self.assertIn("- [ ] 第二台设备", checks)
        self.assertEqual(checks.count("- [x]"), 7)
        for marker in (
            "已配置",
            "已本地自动化验证",
            "预检工作流仍为开发中、未提交",
            "三库独立命中测试",
            "不替代顺的自研控制台",
            "24 小时",
            "100 次",
            "python3 agentarts/scripts/run_all_checks.py",
        ):
            self.assertIn(marker, GUIDE)

    def test_runtime_and_display_boundaries(self):
        for marker in (
            "InvokeRuntime.html",
            "agentarts_07_0056.html",
            "agentarts_05_0053.html",
            "POST /runtimes/{runtime_name}/invocations",
            "x-hw-agentarts-session-id",
            "X-Invoke-Mode",
            "Authorization",
            "只由清的服务端管理",
            "SSE",
            "workflow_finished",
            "waiting",
            "succeeded",
            "unverified",
            "candidates",
            "vulnerabilities",
            "LOCAL_TEST_HARNESS_ONLY",
            "0.79",
            "0.80",
            "N/A",
            "不构成真实损失预测",
        ):
            self.assertIn(marker, GUIDE)
        for marker in (
            "受控存储",
            "禁止向本仓库提交",
            "未导出",
            "manifest.md",
            "screenshots/",
            "trace/",
            "脱敏",
            "scenario_id",
            "rule_version",
            "random_seed",
            "保留期限",
        ):
            self.assertIn(marker, TEMPLATE)
