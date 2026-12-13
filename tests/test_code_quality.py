import ast
import io
import re
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY_DIRS = ("src", "tests", "agentarts")
FRONTEND_GLOBS = (
    "frontend/index.html",
    "frontend/src/*.js",
    "frontend/src/*.css",
    "frontend/test/*.js",
    "frontend/e2e/*.js",
    "frontend/eslint.config.js",
    "frontend/vite.config.js",
    "frontend/playwright.config.js",
    "agentarts/scripts/*.mjs",
    "agentarts/tests/fixtures/*.mjs",
)


def iter_python_files():
    files = []
    for folder in PY_DIRS:
        base = ROOT / folder
        if base.exists():
            files.extend(
                path
                for path in sorted(base.rglob("*.py"))
                if ".venv" not in path.parts and "__pycache__" not in path.parts
            )
    serve = ROOT / "frontend" / "serve.py"
    if serve.exists():
        files.append(serve)
    return files


def docstring_lines(source):
    tree = ast.parse(source)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                found.append(body[0].lineno)
    return found


def test_python_files_have_zero_comments_and_docstrings():
    violations = []
    for path in iter_python_files():
        rel = path.relative_to(ROOT)
        source = path.read_text(encoding="utf-8")
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            if token.type == tokenize.COMMENT:
                violations.append(f"{rel}:{token.start[0]} comment")
        for lineno in docstring_lines(source):
            violations.append(f"{rel}:{lineno} docstring")
    assert not violations, "\n".join(violations)


STRING_LITERAL = re.compile(
    r"'[^'\\]*(?:\\.[^'\\]*)*'|\"[^\"\\]*(?:\\.[^\"\\]*)*\"|`[^`\\]*(?:\\.[^`\\]*)*`"
)


def test_frontend_files_have_zero_comments():
    violations = []
    for pattern in FRONTEND_GLOBS:
        for path in sorted(ROOT.glob(pattern)):
            rel = path.relative_to(ROOT)
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".html" and "<!--" in text:
                violations.append(f"{rel} html comment")
            elif path.suffix == ".css" and "/*" in text:
                violations.append(f"{rel} css comment")
            elif path.suffix in (".js", ".mjs"):
                cleaned = STRING_LITERAL.sub('""', text)
                if "/*" in cleaned:
                    violations.append(f"{rel} block comment")
                for lineno, line in enumerate(cleaned.splitlines(), 1):
                    if re.search(r"(^|[\s;{}()])//", line):
                        violations.append(f"{rel}:{lineno} line comment")
    assert not violations, "\n".join(violations)
