import ast
import re
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from agentarts.contracts.validation import loads
from agentarts.scripts import run_all_checks as checks

ROOT = checks.ROOT


class AcceptanceTests(unittest.TestCase):
    def test_suite_requires_real_complete_success(self):
        def good():
            return None

        def failed():
            self.fail("synthetic failure")

        def skipped():
            self.skipTest("synthetic skipped")

        for items, expected in (
            ([good], True),
            ([], False),
            ([failed], False),
            ([skipped], False),
            ([good, good], False),
        ):
            buf = StringIO()
            suite = unittest.TestSuite(unittest.FunctionTestCase(f) for f in items)
            self.assertEqual(checks.run_suite(suite, buf), expected)

    def test_entry_fails_closed_at_every_step(self):
        filenames = sorted(p.stem for p in (ROOT / "tests").glob("test_*.py"))
        with (
            patch.object(checks.subprocess, "run") as precheck,
            patch.object(checks.unittest.defaultTestLoader, "discover") as discover,
            patch.object(checks, "scan") as safety,
            patch.object(checks, "run_suite") as suite,
            redirect_stdout(StringIO()),
        ):
            discover.return_value = [type(m, (), {"__module__": m})() for m in filenames]
            for rc, healthy, issues in [
                (0, True, []),
                (1, True, []),
                (0, False, []),
                (0, True, ["redacted"]),
            ]:
                precheck.return_value.returncode = rc
                safety.return_value = issues
                suite.return_value = healthy
                self.assertEqual(checks.main(), int(bool(rc or not healthy or issues)))
            remaining = [m for m in filenames if m != "test_adapter"]
            discover.return_value = [type(m, (), {"__module__": m})() for m in remaining]
            precheck.return_value.returncode = 0
            suite.return_value = True
            safety.return_value = []
            with patch.object(Path, "glob", return_value=[Path(m + ".py") for m in remaining]):
                self.assertEqual(checks.main(), 1)
            discover.return_value = []
            safety.return_value = []
            self.assertEqual(checks.main(), 1)

    def test_python39_syntax_and_no_network_clients(self):
        for path in ROOT.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 9))
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                if isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""]
                for name in modules:
                    self.assertNotIn(
                        name.split(".")[0],
                        {"requests", "httpx", "urllib", "http", "socket", "aiohttp"},
                        path,
                    )

    def test_all_data_is_strict_json(self):
        for path in ROOT.rglob("*.json*"):
            if path.suffix not in (".json", ".jsonl"):
                continue
            data = path.read_text(encoding="utf-8")
            for doc in data.splitlines() if path.suffix == ".jsonl" else [data]:
                with self.subTest(path=path):
                    self.assertTrue(loads(doc))

    def test_local_markdown_links(self):
        for path in ROOT.rglob("*.md"):
            for link in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
                if link.startswith(("https://", "#")):
                    continue
                with self.subTest(path=path, link=link):
                    self.assertTrue((path.parent / link.split("#")[0]).exists())

    def test_recorded_hits_are_real_card_ids(self):
        record = (ROOT / "docs/kb_console_check.md").read_text(encoding="utf-8")
        query = loads((ROOT / "benchmarks/main_case.json").read_text(encoding="utf-8"))[
            "raw_rule_text"
        ]
        self.assertIn("> " + query, record)
        for path in (ROOT / "knowledge").glob("*/cards.jsonl"):
            cards = [loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            kb = cards[0]["kb_type"]
            (row,) = [line for line in record.splitlines() if line.startswith("| BreakPoint-" + kb)]
            self.assertCountEqual(
                re.findall(r"([ABC]\d\d) [01]\.\d\d", row), [c["id"] for c in cards]
            )
        self.assertIn("工作流中知识检索节点", record)

    def test_disconnected_example_reproduces_all_three_responses(self):
        from agentarts.workflow.metrics_validator import validate_report
        from agentarts.workflow.offline_runner import run

        data = loads((ROOT / "contracts/examples/positive.json").read_text(encoding="utf-8"))
        out = run(data["workflow_input"], transport=None)
        self.assertEqual(out, data["workflow_output"])
        validate_report(data["workflow_output"], expected_input=data["workflow_input"])
        for name in ("attack_response", "retest_response"):
            self.assertEqual(data[name], {k: out[k] for k in data[name]})
        self.assertEqual(out["error"]["code"], "MCP_NOT_CONNECTED")
        self.assertFalse(out["vulnerabilities"] or out["blue_patches"])

    def test_each_gate_has_an_evidence_report(self):
        for n in range(5):
            path = ROOT / "docs" / "reports" / f"gate_{n}.md"
            report = path.read_text(encoding="utf-8")
            for phrase in (
                f"阶段 {n} 验证报告",
                "本阶段新增或修改",
                "python3 agentarts/precheck/check.py",
                "红线自查",
                "已本地自动化验证",
                "本阶段未覆盖的控制台测试",
                "本阶段未覆盖的后端联调",
            ):
                self.assertIn(phrase, report)
            if n == 4:
                self.assertEqual(report.count("| [x] "), 9)

    def test_suggestion_is_not_an_evidence_channel(self):
        from agentarts.workflow.offline_runner import agent_stub, main_input, run

        def unsafe(name, inputs):
            result = agent_stub(name, inputs)
            if name == "blue":
                result["investigation_suggestions"] = ["已证实漏洞成立"]
            return result

        payload = main_input()
        payload["request"]["raw_rule_text"] = "会员88折"
        report = run(payload, agent=unsafe)
        self.assertEqual(report["error"]["code"], "INVALID_AGENT_OUTPUT")
        self.assertFalse(report["vulnerabilities"] or report["investigation_suggestions"])
