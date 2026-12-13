import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = (ROOT / "docs/agentarts_capability_matrix.md").read_text(encoding="utf-8")
RUNS = json.loads((ROOT / "precheck/runs.json").read_text(encoding="utf-8"))


def rows(section):
    table = MATRIX.split(section, 1)[1].split("\n##", 1)[0]
    lines = [line for line in table.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]]


class CapabilityEvidence(unittest.TestCase):
    def test_only_recorded_business_results(self):
        expected = []
        for run in RUNS:
            result = run["output"]
            self.assertFalse(result["vulnerabilities"] or result["blue_patches"])
            self.assertEqual("not_run", result["retest_status"])
            expected.append(
                [
                    run["case"],
                    result["status"],
                    str(len(result["parsed_rules"])),
                    str(len(result["candidates"])),
                    result["reason"],
                    f"{run['seconds']} s",
                ]
            )
        self.assertCountEqual(["mixed", "invalid", "explicit"], [r[0] for r in expected])
        self.assertCountEqual(expected, rows("## 历史基线"))

    def test_no_scope_expansion_from_visible_nodes(self):
        recorded = {"开始 → 大模型 → 结束", "试运行调用详情"}
        pending = {
            "多 Agent 与工作流编排",
            "MCP 节点",
            "HTTP 请求节点",
            "知识检索节点",
            "条件判断",
            "有界循环",
            "代码节点",
            "InvokeRuntime API 鉴权",
            "流式响应",
            "异步调用",
            "网页发布与有效期",
            "Trace 导出",
            "工作流 DSL 导入",
        }
        entries = rows("## 逐项核验")
        self.assertCountEqual(recorded | pending, [row[0] for row in entries])
        for name, state, check, fallback in entries:
            with self.subTest(capability=name):
                self.assertTrue(check and fallback)
                if name in recorded:
                    self.assertIn("已控制台" + "实测", state)
                else:
                    self.assertIn(state, ("待控制台实测", "待控制台实测，待与清联调"))

    def test_workflow_import_is_read_only_observation(self):
        observations = MATRIX.split("### 本次 Safari 只读核对")[1].split("## 逐项核验")[0]
        for term in (
            "任务型",
            "未提交",
            "导入AgentArt DSL",
            "导入Dify DSL",
            ".jsonl",
            "128 MB",
            "已取消，未上传",
            "知识库 JSONL",
            "不能按工作流 DSL 上传",
        ):
            self.assertIn(term, observations)
