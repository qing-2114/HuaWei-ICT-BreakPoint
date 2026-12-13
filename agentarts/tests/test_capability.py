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
        scopes = {
            "历史预检": {"开始 → 大模型 → 结束", "试运行调用详情"},
            "生产归档": {
                "多 Agent 与工作流编排",
                "知识检索节点",
                "代码节点",
                "InvokeRuntime API 鉴权",
                "流式响应",
            },
            "导出核对": {"工作流 DSL 导入"},
            "代码逻辑": {"条件判断", "有界循环"},
            "桥接层": {"MCP 节点", "HTTP 请求节点", "异步调用"},
            "自研指挥台": {"网页发布与有效期"},
            "应用归档": {"Trace 导出"},
        }
        expected = {name: scope for scope, names in scopes.items() for name in names}
        entries = rows("## 逐项核验")
        self.assertCountEqual(expected.keys(), [row[0] for row in entries])
        graph = json.loads((ROOT / "cloud/workflow.json").read_text(encoding="utf-8"))
        kinds = [n["type"] for n in graph]
        self.assertEqual(set(kinds), {"Start", "End", "Code", "LLM", "KnowledgeRepo"})
        units = {
            "多 Agent 与工作流编排": ("LLM", " LLM"),
            "代码节点": ("Code", " Python"),
            "知识检索节点": ("KnowledgeRepo", "检索"),
        }
        for name, scope, result, limit in entries:
            with self.subTest(capability=name):
                self.assertTrue(result and limit)
                self.assertEqual(scope, expected[name])
                if name in units:
                    kind, unit = units[name]
                    self.assertIn(f"{kinds.count(kind)} 个{unit}", result)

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
