import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT.parent))
    sys.dont_write_bytecode = True

from agentarts.contracts.validation import DRAFT, _definitions


def expand(node, defs):
    if isinstance(node, list):
        return [expand(child, defs) for child in node]
    if not isinstance(node, dict):
        return node
    result = {k: expand(v, defs) for k, v in node.items() if k != "$ref"}
    if "$ref" in node:
        target = expand(defs[node["$ref"].split("/")[-1]], defs)
        return {"allOf": [target, result]} if result else target
    return result


def exports():
    defs = _definitions()
    for role in ("parser", "red", "judge", "blue", "retest"):
        for direction in ("input", "output"):
            name = role + "_" + direction
            yield (
                ROOT / "agents" / role / (direction + ".flat.json"),
                {
                    "$schema": DRAFT,
                    "title": name,
                    **expand(defs[name], defs),
                },
            )


if __name__ == "__main__":
    for path, schema in exports():
        path.write_text(json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
