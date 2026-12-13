import json
import tempfile
import unittest
from pathlib import Path

from agentarts.scripts.safety_scan import _unsupported, scan, sensitive, unsafe_trace


class SafetyScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "agentarts"
        self.root.mkdir()
        self.fixture = self.root / "case.md"

    def test_actual_tree(self):
        self.assertEqual(scan(Path(__file__).resolve().parents[1]), [])

    def rejected(self, data, label):
        self.fixture.write_text("示例\n" + data, encoding="utf-8")
        issues = scan(self.root)
        self.assertTrue(any("case.md:2 " + label in msg for msg in issues), issues)
        self.assertNotIn(data, "\n".join(issues))

    def test_credentials(self):
        marker = "fixture" * 3
        for key in (
            "api_key",
            "API-KEY",
            "X-Auth-Token",
            "accessKeyId",
            "secret_key",
            "Authorization",
            "password",
            "username",
            "密钥",
            "账号",
            "SK",
        ):
            with self.subTest(key=key):
                self.rejected(json.dumps({key: marker}), "疑似凭证")
        for text in (
            "Bearer " + marker,
            "sk-" + marker,
            "ghp_" + marker,
            "AKIA" + "Z" * 16,
            "-----BEGIN " + "PRIVATE KEY-----",
            "https://" + "demo:" + marker + "@invalid.example",
            "eyJ" + marker + "." + marker + "." + marker,
        ):
            self.rejected(text, "疑似凭证")
        self.assertFalse(any(marker in issue for issue in scan(self.root)))

    def test_mobile_and_order_patterns(self):
        for separator in ("", "-", " ", "\u200b"):
            phone = separator.join(("139", "0" * 4, "0" * 4))
            self.rejected("联系电话 +86 " + phone, "疑似个人联系方式")
        self.rejected("sample" + "@" + "example.invalid", "疑似个人联系方式")
        for text in (
            "订单号：" + "X" * 11,
            json.dumps({"order_id": "demo-" + "0" * 7}),
            "9" * 18,
            "ORD-" + "5" * 8,
        ):
            self.rejected(text, "疑似订单或个人编号")

    def test_sdk_fields_and_runtime_redaction(self):
        for key in ("HUAWEICLOUD_SDK_AK", "HUAWEICLOUD_SDK_SK", "HUAWEICLOUD_SDK_SECURITY_TOKEN"):
            for raw in (
                key + "=" + "Z" * 40,
                json.dumps({key.lower(): "A" * 20}),
                key.replace("_", "\u200b＿") + "＝" + "T" * 40,
            ):
                with self.subTest(key=key):
                    self.rejected(raw, "疑似凭证")
                    self.assertTrue(sensitive(raw))
                    self.assertTrue(unsafe_trace(raw))
            self.assertTrue(sensitive(key))
        for text in ("Autho rization", "B e a r e r", "订单号", "api" + "_key:", "order-ID"):
            self.assertTrue(sensitive(text))
        self.assertFalse(sensitive("本地工具超时，尚未完成"))
        self.assertFalse(sensitive("会员88折；支持部分退货"))

    def test_trace_claims(self):
        for claim in (
            "MCP计算失败，金额由模型估算",
            "复测超时，尚未完成",
            "由大模型代算",
            "MCP timed out",
            "LLM estimated loss",
            "status=failed",
            "not_executed",
        ):
            self.assertTrue(unsafe_trace(claim), claim)
        for trace in (
            "gross=40000 cents",
            "normal_user_scenarios_preserved=4/5",
            "refund: gross item price without benefit clawback, 10000 cents",
        ):
            self.assertFalse(unsafe_trace(trace), trace)

    def test_numeric_bounds_are_qualified(self):
        for limit in (10**12 - 10000, 10**12, -(10**12), 10**15, -(10**15), -(10**19), 2**63 - 1):
            key = "minimum" if limit < 0 else "maximum"
            self.fixture.write_text(json.dumps({key: limit}), encoding="utf-8")
            self.assertEqual(scan(self.root), [])
            self.rejected("订单号=" + str(abs(limit)), "疑似订单或个人编号")
        fraction = "7" + "9" * 16
        self.fixture.write_text("0." + fraction, encoding="utf-8")
        self.assertEqual(scan(self.root), [])
        self.rejected("订单号=" + fraction, "疑似订单或个人编号")

    def test_frontend_script_is_scanned_as_text(self):
        path = self.root / "frontend.mjs"
        path.write_text("export const ready = true", encoding="utf-8")
        self.assertEqual(scan(self.root), [])
        path.write_text("HUAWEICLOUD_SDK_SK" + "=" + "Z" * 40, encoding="utf-8")
        self.assertEqual(scan(self.root), ["frontend.mjs:1 疑似凭证"])

    def test_cloud_claim_negation_is_local_to_one_claim(self):
        claim = "MCP 已控制台" + "实测"
        linked = "五角色已在华为云 AgentArts " + "跑通"
        warning = "请勿声称 " + claim
        self.assertEqual([_unsupported(v) for v in (claim, linked, warning)], [True, True, False])
        for text in (
            linked,
            warning + "，但" + linked,
            "预检 " + claim,
            "AgentArts 联调" + "已通过",
            "MCP 已经在 AgentArts 上" + "验证",
        ):
            self.rejected(text, "超出实测范围")
        for prefix in ("请勿声称", "不得对外宣称", "禁止虚假宣传", "不应标注为", "未声称"):
            self.assertFalse(_unsupported(prefix + "“" + claim + "”"))
            self.assertFalse(_unsupported(prefix + "“" + linked + "”"))
        self.assertFalse(_unsupported("已本地真实 MCP 引擎验证，待华为云控制台实测"))

    def test_unsupported_console_and_publish_claims(self):
        label = "已控制台" + "实测"
        for claim in (
            "MCP " + label,
            "预检与五角色闭环" + label,
            "预检" + label + "。网页" + label,
            "工作流内知识库召回" + label,
            "InvokeRuntime 已在华为云控制台" + "实测",
            "AgentArts web deployed" + " successfully",
            "MCP tested" + " on the console",
            json.dumps({"console_" + "verified": True}),
            "MCP 线上调用" + "成功",
            "网页发布" + "成功",
            "控制台" + "已验证",
            json.dumps({"status": label}),
        ):
            with self.subTest(claim=claim):
                self.rejected(claim, "超出实测范围")
        self.rejected(json.dumps({"trace_" + "id": "synthetic-" + "x" * 8}), "未核验")
        self.rejected("发布地址" + "=https://example.invalid", "未核验")

    def test_recorded_and_pending_scopes(self):
        label = "已控制台" + "实测"
        self.fixture.write_text(
            "\n".join(
                (
                    "预检三例 " + label,
                    "三库独立命中测试 " + label,
                    "MCP 节点待控制台实测",
                    "五角色已本地自动化验证。待与清联调。",
                    "No credentials. Not yet tested on the console.",
                    json.dumps({"console_" + "verified": False}),
                    "API Key 和密码仅放清的服务端。",
                    "成本比例为 6000 基点，演示订单 30000 分。",
                )
            ),
            encoding="utf-8",
        )
        self.assertEqual(scan(self.root), [])

    def test_file_policy_and_no_links(self):
        names = [
            ".env.local",
            "credentials.json",
            "server.key",
            "archive.zip",
            "debug.log",
            "export.har",
        ]
        for name in names:
            (self.root / name).write_bytes(b"")
        self.fixture.write_bytes(b"\xff")
        (self.root / "raw.txt").write_bytes(b"a\0b")
        (self.root / "external").symlink_to(self.root.parent, target_is_directory=True)
        (self.root / "mirror.md").symlink_to(self.fixture)
        issues = scan(self.root)
        self.assertEqual(len(issues), len(names) + 4, issues)
        self.assertEqual(sum("禁止符号链接" in msg for msg in issues), 2)
        self.assertEqual(issues, scan(self.root))
        self.assertTrue(scan(self.root / "external"))
        self.assertTrue(scan(self.root / "missing"))

    def test_sensitive_file_name_redacted(self):
        number = "137" + "0" * 8
        (self.root / (number + ".txt")).write_text("sample", encoding="utf-8")
        issues = scan(self.root)
        self.assertEqual(len(issues), 1)
        self.assertNotIn(number, issues[0])
