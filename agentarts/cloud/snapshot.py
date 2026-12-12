"""Check the v1.0.0 business graph without loading any remote code or credentials."""

import argparse
import hashlib
import json
from pathlib import Path

if __package__:
    from .code_nodes import sources
else:
    from code_nodes import sources

MANIFEST = Path(__file__).with_name("workflow.json")
FIELDS = {
    "Start": (),
    "Code": ("exec_env",),
    "KnowledgeRepo": (
        "search_mode",
        "top_k",
        "recall_threshold",
        "show_source",
        "faq_threshold",
        "retrieve_image",
        "need_extras_faq_search",
    ),
    "LLM": (
        "template_content",
        "system_prompt",
        "temperature",
        "top_p",
        "frequency_penalty",
        "response_format",
        "max_tokens",
        "stream",
        "enable_history",
        "history_size",
    ),
    "End": ("response_mode", "response_template", "is_stream_out"),
}


def digest(code):
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def project(dsl):
    """Reduce a native serial graph to comparable business fields in memory."""
    nodes = {}
    for node in dsl["nodes"]:
        key = node["id"]
        kind = node["type"]
        config = node.get("configs", {})
        if key in nodes:
            raise ValueError("duplicate node")
        inputs = {}
        for port in node.get("inputs", []):
            value = port["value"]
            if value["type"] != "ref" or port["name"] in inputs:
                raise ValueError("unexpected binding")
            ref = value["content"]
            inputs[port["name"]] = [ref["ref_node_id"], ref["ref_var_name"], port["type"]]
        outputs = [
            [p["name"], p["type"], p.get("required", False)] for p in node.get("outputs", [])
        ]
        settings = {k: config[k] for k in FIELDS[kind]}
        if kind == "Code":
            settings["sha256"] = digest(config["code"])
        nodes[key] = {
            "id": key,
            "name": node["name"],
            "type": kind,
            "inputs": inputs,
            "outputs": outputs,
            "settings": settings,
        }
    chain = []
    links = {}
    for edge in dsl["edges"]:
        if edge["exception_branch"] or edge["source"] in links:
            raise ValueError("unexpected branch")
        links[edge["source"]] = edge["target"]
    key = "node_start"
    while key in nodes:
        chain.append(nodes.pop(key))
        if key == "node_end":
            break
        key = links.pop(key)
    if nodes or links or not chain or chain[-1]["id"] != "node_end":
        raise ValueError("not one complete chain")
    return chain


def checked_sources(chain):
    code = sources()
    expected = {n["id"]: n["settings"]["sha256"] for n in chain if n["type"] == "Code"}
    if {k: digest(v) for k, v in code.items()} != expected:
        raise ValueError("Node source drift. Review the changes against the console version.")
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check-export", type=Path, help="private native JSONL, read only")
    group.add_argument("--show", help="print one reconstructed Python node, e.g. node_verify")
    args = parser.parse_args()
    chain = json.loads(MANIFEST.read_text(encoding="utf-8"))
    code = checked_sources(chain)
    if args.show:
        if args.show not in code:
            parser.error("Unknown code node")
        print(code[args.show], end="")
        return
    if args.check_export:
        try:
            lines = args.check_export.read_text(encoding="utf-8").splitlines()
            actual = project(json.loads(lines[-1])["dsl"])
        except (OSError, ValueError, IndexError, TypeError, KeyError, AttributeError):
            parser.error("Cannot read a single serial workflow from the export")
        if actual != chain:
            parser.error("Export differs from the stored business graph")
        print("Export matches business fields. Resource bindings excluded.")
    print(f"{len(chain)} nodes, {len(code)} Python digests matched")


if __name__ == "__main__":
    main()
