#!/usr/bin/env python3
"""BreakPoint Gate 0–4. Local engine and injected failures. Returns nonzero for failures, skips or missing checks."""
from collections import Counter
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT.parent))

from agentarts.scripts.safety_scan import scan


# A deleted test file disappears from both the directory listing and discovery.
# Keep the reviewed module set independent of both, while permitting new modules.
REQUIRED_MODULES = {"test_" + name for name in (
    "acceptance", "adapter", "audit", "baseline", "blueprint", "capability", "cloud", "contracts",
    "engine", "failures", "frontend", "handoff", "knowledge", "metrics", "parser", "prompts",
    "regression", "roles", "runner", "safety_scan", "stubs", "validation",
)}


def methods(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from methods(item)
        else:
            yield item


def run_suite(suite, stream):
    tests = list(methods(suite))
    by_module = Counter(t.__class__.__module__ for t in tests)
    for name, count in sorted(by_module.items()):
        print(f"  {name}  {count}", file=stream)
    result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    ok = (result.wasSuccessful() and not result.skipped and not result.expectedFailures
          and len(tests) == result.testsRun > 0 and len({t.id() for t in tests}) == len(tests))
    print(f"总数 {result.testsRun}，失败 {len(result.failures)}，错误 {len(result.errors)}，"
          f"跳过 {len(result.skipped)}，预期失败 {len(result.expectedFailures)}，"
          f"意外成功 {len(result.unexpectedSuccesses)}", file=stream)
    if not ok:
        print("门禁未通过。请检查缺失、重复、跳过或失败的测试。", file=stream)
    return ok


def main():
    print("LOCAL_REAL_MCP + LOCAL_TEST_HARNESS_ONLY · Python", sys.version.split()[0], flush=True)
    print("1/3 · 历史预检转录", flush=True)
    baseline = subprocess.run([sys.executable, "agentarts/precheck/check.py"],
                              cwd=ROOT.parent, check=False)
    print("预检退出码", baseline.returncode, flush=True)
    print("2/3 · Gate 0–4 真实引擎、角色、异常与变异测试")
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*.py")
    available = {p.stem for p in (ROOT / "tests").glob("test_*.py")}
    discovered = {test.__class__.__module__ for test in methods(suite)}
    missing = REQUIRED_MODULES - available
    if missing:
        print("缺失必需测试模块", sorted(missing))
    if available != discovered:
        print("测试文件与已加载模块不一致", sorted(available ^ discovered))
    passed = run_suite(suite, sys.stdout)
    print("3/3 · 敏感内容与控制台证据范围检查")
    findings = scan(ROOT)
    for item in findings:
        print(item)
    print("扫描命中", len(findings))
    ok = baseline.returncode == 0 and passed and not missing and available == discovered and not findings
    print("本地验收通过" if ok else "本地验收未通过")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
