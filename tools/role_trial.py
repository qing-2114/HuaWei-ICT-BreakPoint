"""Build an isolated AgentArts exercise from the reviewed v1.5.2 graph.

The only permitted start values are the synthetic case names below. No cloud
metadata, credentials, deployment operations or native exports are used here.
"""

import inspect
import json
from textwrap import dedent
from typing import TYPE_CHECKING

from agentarts.cloud import code_nodes
from agentarts.cloud.snapshot import checked_sources
from tools import panel
from tools.receipt_audit import CASES
from tools.topics import route, standardize

# Names supplied by the AgentArts code node generator when the functions
# below are compiled into separate, self-contained node bodies.
if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import cast

    from tools.panel import (
        bind_drafts,
        counterexamples,
        encode,
        prepare_task,
        require,
        validate_extra,
    )

    FIXED = cast(dict, None)
    EXPECTED = cast(dict, None)
    LIB = cast(str | None, None)
    ROLE = cast(str, None)
    original = cast(Callable, None)
    pack = cast(Callable, None)
    get_vote = cast(Callable, None)

FIXTURES = ("01+04", "05", "08+12", "16", "promo-cost-6400", "03")
TASKS = {
    "node_parse": "parser",
    "node_cases": "red",
    "node_risk": "judge",
    "node_scope": "blue",
    "node_compare": "retest",
}
DECISIONS = {
    "node_plans": "parser",
    "node_sim": "red",
    "node_verdict": "judge",
    "node_patch": "blue",
    "node_report": "retest",
}


def _start(args):
    case = args["payload"].strip()
    require(case in FIXED, "synthetic input only")
    result = original({"payload": pack(FIXED[case])})
    state = json.loads(result["state"])
    require(state["status"] == "running", "guard")
    state["trial"] = {"case": case, "prior": {}, "votes": {}, "found": {}}
    result["state"] = pack(state)
    return result


def _prepare(args):
    result = original(args)
    state = json.loads(result["state"])
    trial = state["trial"]
    require(result["task"] != "SKIP", "input not eligible for trial")
    task = json.loads(result["task"])
    references = []
    if LIB:
        audit = state["knowledge"][LIB]
        actual = audit["accepted"]
        wanted, refs = EXPECTED[trial["case"]]
        admitted = [cid for cid in wanted if cid in actual]
        trial["found"][LIB] = admitted
        field = {"A": "cards", "B": "terms", "C": "templates"}[LIB]
        task[field] = {cid: task[field][cid] for cid in admitted}
        audit.pop("embedded_fallback", None)
        audit["accepted"] = admitted
        if LIB == "B":
            state["terms"] = task[field]
            references = [r for r in refs if r["card"] in admitted]
    args_for_task = {"task": pack(task)}
    values = {"node_cases": result, "node_scope": result}
    task = prepare_task(
        ROLE, args_for_task, values, state, trial["prior"], {"B": {"references": references}}, trial
    )
    trial["pending"] = task
    result["task"] = encode({"task": task, "prior": trial["prior"]})
    result["state"] = pack(state)
    return result


def _consume(args):
    state = json.loads(args["state"])
    trial = state.pop("trial")
    answer = get_vote(args["vote"])
    vote, choice = validate_extra(ROLE, trial.pop("pending"), answer)
    trial["prior"].update(choice)
    trial["votes"][ROLE] = vote
    if ROLE == "red":
        order = choice["priority"]
        state["candidates"].sort(
            key=lambda row: order.index(row["plan_id"]) if row["plan_id"] in order else len(order)
        )
        vote = {"ready": order}
        trial["counterexamples"] = counterexamples(state, include_digests=False)
    result = original({"state": pack(state), "vote": pack(vote)})
    if ROLE == "retest":
        report = json.loads(result["result"])
        checks = report["role_checks"]
        require(len(checks) == 5 and set(checks.values()) == {"matched"}, "vote mismatch")
        prior = trial["prior"]
        trial.pop("counterexamples", None)
        trial["status"] = report["status"]
        trial["rounds"] = len(report["rounds"])
        trial["draft_scope"] = "human_review_only"
        trial["diffs"] = {}
        if report["status"] == "completed":
            trial["diffs"] = bind_drafts(report, prior["drafts"], prior["primary"])
        else:
            require(prior["disposition"] == "manual_review", "review required")
        return {"result": pack(trial)}
    state = json.loads(result["state"])
    require(state["status"] == "running", "evidence conflict")
    state["trial"] = trial
    result["state"] = pack(state)
    return result


def _snippets(*functions):
    return "\n".join(inspect.getsource(f) for f in functions)


def build():
    """Return Python and role prompts only. Keep production bindings separate."""
    sources = checked_sources(panel.CHAIN)
    prompts = {
        node["id"]: panel.prompt_for(node["id"][5:], node)
        for node in panel.CHAIN
        if node["type"] == "LLM"
    }
    queries = {}
    for case in FIXTURES:
        q = json.loads(panel.encode(CASES[case]["query"]))
        q["request"]["raw_rule_text"] = standardize(q["request"]["raw_rule_text"])
        queries[case] = q
    extensions = {"node_guard": (f"FIXED={queries!r}\n", _start)}
    for node, role in TASKS.items():
        lib = panel.CONTEXT_NODES.get(node, (None,))[0]
        subset = {}
        if lib:
            for case, query in queries.items():
                cards, refs = route(query["request"]["raw_rule_text"], lib)
                subset[case] = ([item["id"] for item in cards], refs)
        definitions = (
            f"ROLE={role!r}\nLIB={lib!r}\nEXPECTED={subset!r}\nMECHANISMS={panel.MECHANISMS!r}\n"
        ) + _snippets(panel.encode, panel.boundary_constraints, panel.prepare_task)
        extensions[node] = (definitions, _prepare)
    for node, role in DECISIONS.items():
        definitions = f"ROLE={role!r}\nROLE_FIELDS={panel.ROLE_FIELDS!r}\n" + _snippets(
            panel.validate_extra
        )
        if role == "red":
            definitions += _snippets(panel.counterexamples)
        if role == "blue":
            definitions += "\nimport re\nimport unicodedata\n" + code_nodes.sandbox_source(
                code_nodes.s
            ).removeprefix(code_nodes.base)
        if role == "retest":
            definitions += (
                f"\nCHECKS={panel.CHECKS!r}\n"
                + code_nodes.sandbox_source(code_nodes.guard).removeprefix(code_nodes.base)
                + "\n"
                + _snippets(panel.bind_drafts)
            )
        extensions[node] = (definitions, _consume)
    for node, (definitions, fn) in extensions.items():
        body = dedent(inspect.getsource(fn)).replace(
            f"def {fn.__name__}(args):", "def main(args: dict) -> dict:"
        )
        sources[node] = (
            sources[node].replace("def main(", "def original(")
            + f"\nBOUNDARY={panel.BOUNDARY!r}\n"
            + _snippets(panel.require)
            + definitions
            + "\n"
            + body
        )
    return sources, prompts
