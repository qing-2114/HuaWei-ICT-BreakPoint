import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from agentarts.contracts.validation import loads
from agentarts.knowledge.search import LIBRARIES

ROOT = Path(__file__).resolve().parents[1]
FLOW = ROOT / "workflow"
SPEC = loads((FLOW / "workflow_spec.json").read_text(encoding="utf-8"))
NODES = SPEC["nodes"]
DEFS = loads((FLOW / SPEC["contract"]).read_text(encoding="utf-8"))["$defs"]
SIM = "simulate_promo_exploit"
ESTIMATE = "estimate_financial_exposure"
VERIFY = "verify_rule_patch"


def required(name):
    schema = DEFS[name]
    if "$ref" in schema:
        return required(schema["$ref"].split("/")[-1])
    return set(schema["required"])


def walk(*events):
    path = [SPEC["entry"]]
    for event in events:
        path.append(NODES[path[-1]]["next"][event])
    return path


PARSED = ("ok", "ok", "OK", "ok", "ok")
JUDGED = (*PARSED, "next_item", "valid", "proof_saved", "score", "ok")
BLUE = (*JUDGED, "ok", "ok")
ROUND = ("ready", "ok", "ok", "ok", "ok", "ok")


class WorkflowBlueprint(unittest.TestCase):
    def test_reachable_and_only_two_bounded_cycles(self):
        self.assertEqual("LOCAL_BLUEPRINT_ONLY", SPEC["artifact"])
        self.assertEqual("End", SPEC["terminal"])
        self.assertFalse(NODES["End"]["next"])
        seen = set()
        loop_edges = {(SIM, "not_reproduced"), (ESTIMATE, "proof_saved"), ("Decision", "retry")}

        def visit(node, ancestors):
            self.assertNotIn(node, ancestors, "unbounded cycle")
            seen.add(node)
            targets = NODES[node]["next"]
            if not targets:
                self.assertEqual("End", node)
            for event, target in targets.items():
                if (node, event) not in loop_edges:
                    visit(target, ancestors | {node})

        visit(SPEC["entry"], set())
        self.assertEqual(set(NODES), seen)
        self.assertEqual(
            SPEC["limits"]["max_plans"],
            DEFS["red_output"]["properties"]["attack_plans"]["maxItems"],
        )
        self.assertEqual(NODES["Plans"]["items"], "Red.attack_plans")
        self.assertEqual(NODES[SIM]["next"]["not_reproduced"], "Plans")
        self.assertEqual(NODES[ESTIMATE]["next"]["proof_saved"], "Plans")
        self.assertEqual(NODES["Decision"]["next"]["retry"], "Blue")

    def test_bindings_match_every_required_field(self):
        for name, node in NODES.items():
            with self.subTest(node=name):
                if node["kind"] in ("llm", "mcp"):
                    tool = {
                        "SimAfter": SIM,
                        "EstimateAfter": ESTIMATE,
                        "RiskAfter": "calculate_risk_metrics",
                    }.get(name, name.lower())
                    self.assertEqual(node.get("tool", name.lower()), tool)
                    self.assertEqual(node["input"], tool + "_input")
                    self.assertEqual(node["output"], tool + "_output")
                    self.assertIn(node["output"], DEFS)
                    expected = set(DEFS[node["input"]]["properties"])
                    if name == "RiskAfter":
                        expected = {"loss_before_cents", "loss_after_cents"}
                    if name == "calculate_risk_metrics":
                        expected -= {"loss_before_cents", "loss_after_cents"}
                    self.assertTrue(required(node["input"]) <= expected)
                    self.assertEqual(set(node["bindings"]), expected)
                if node["kind"] == "llm":
                    self.assertEqual(
                        (FLOW / node["prompt"]).resolve(),
                        ROOT / "agents" / name.lower() / "system.txt",
                    )
                    self.assertTrue((FLOW / node["prompt"]).is_file())
                    for key in ("scenario_id", "rule_version"):
                        self.assertEqual(node["bindings"][key], "Start." + key)
        self.assertEqual(set(NODES["Report"]["bindings"]), required("workflow_output"))
        self.assertEqual(NODES["Report"]["output"], NODES["End"]["input"])
        self.assertEqual(NODES[VERIFY]["context"]["original_plans"], "Red.attack_plans")
        self.assertEqual(
            NODES[VERIFY]["bindings"]["normal_user_scenarios"], "state.normal_user_scenarios"
        )
        self.assertEqual(
            NODES[ESTIMATE]["bindings"]["loss_per_order_cents"], SIM + ".exploit_gain_cents"
        )
        self.assertEqual(NODES["Judge"]["bindings"]["mcp_proofs"], "state.mcp_proofs")
        self.assertEqual(NODES["Retest"]["bindings"]["verification"], VERIFY)

    def test_only_recorded_libraries_and_intended_roles(self):
        console = (ROOT / "docs/kb_console_check.md").read_text(encoding="utf-8")
        names = set()
        for code, (_, role, _) in LIBRARIES.items():
            node = NODES["KB" + code]
            names.add(node["library"])
            self.assertIn("| " + node["library"] + " |", console)
            self.assertEqual(node["kb_type"], code)
            self.assertEqual(node["next"], {"ok": role.split("/")[0]})
            for consumer in role.split("/"):
                self.assertEqual(NODES[consumer]["bindings"]["knowledge"], "KB" + code)
                kb = DEFS[consumer.lower() + "_input"]["properties"]["knowledge"]["items"]
                self.assertEqual(code, kb["properties"]["kb_type"]["const"])
            self.assertEqual(node["normalize"], "normalize_cards(" + code + ", output_list)")
        self.assertEqual(len(names), 3)

    def test_plans_empty_unverified_conflict_and_injection(self):
        self.assertEqual(
            walk("ok", "ok", "NO_PROMO_RULE", "ok"), ["Start", "KBB", "Parser", "Report", "End"]
        )
        for events in (
            (*PARSED, "done", "ok", "ok", "UNVERIFIED_RISK"),
            (*PARSED, "next_item", "not_reproduced", "done", "ok", "ok", "UNVERIFIED_RISK"),
            (*JUDGED, "EVIDENCE_CONFLICT"),
        ):
            path = walk(*events, "ok")
            self.assertEqual(path[-2:], ["Report", "End"])
            self.assertNotIn(VERIFY, path)
            if events[-1] == "EVIDENCE_CONFLICT":
                self.assertNotIn("Blue", path)
            else:
                self.assertNotIn(ESTIMATE, path)

    def test_retest_branch_and_exhaustion(self):
        self.assertEqual(SPEC["limits"]["max_rounds"], 2)
        self.assertEqual(SPEC["state"]["retry_count"], 0)
        self.assertEqual(SPEC["guards"]["retry_updates"]["retry_count"], 1)
        self.assertEqual(SPEC["guards"]["exhausted_updates"]["retry_count"], 2)
        self.assertIn("retry_count == 0", SPEC["guards"]["retry"])
        self.assertEqual(SPEC["limits"]["min_ux"], 0.80)
        for outcome in ("passed", "UX_REGRESSION_FAILED", "MAX_RETRY_EXCEEDED"):
            retry = ("retry", *ROUND) if outcome == "MAX_RETRY_EXCEEDED" else ()
            path = walk(*BLUE, *ROUND, *retry, outcome, "ok")
            self.assertEqual(path.count(VERIFY), 2 if retry else 1)
            self.assertEqual(path[-2:], ["Report", "End"])
        second = walk(*BLUE, *ROUND, "retry", *ROUND, "passed", "ok")
        self.assertEqual(second.count("Blue"), 2)
        self.assertEqual(second.count(SIM), 1)
        self.assertEqual(second.count("Retest"), 2)
        self.assertEqual(second[-1], "End")

    def test_error_routes_and_split_api(self):
        outcomes = SPEC["outcomes"]
        self.assertEqual(outcomes["completed"], ["passed"])
        self.assertCountEqual(
            outcomes["needs_review"] + outcomes["failed"], DEFS["error_code"]["enum"]
        )
        self.assertEqual(SPEC["limits"]["node_retries"], 0)
        self.assertEqual(SPEC["failure_route"]["default"], "Report")
        self.assertEqual(SPEC["failure_route"]["report_failure"], "abort")
        for name in ("attack", "retest"):
            link = SPEC["fallback"][name]
            self.assertEqual(link["path"], "/api/v1/chaos/" + name)
            self.assertEqual(link["input"], name + "_request")
            self.assertEqual(link["output"], name + "_response")
            for key in ("input", "output"):
                self.assertIn(link[key], DEFS)

    def test_state_and_semantic_bindings(self):
        for k, path in NODES["Report"]["bindings"].items():
            owner = (
                "context."
                if k in {"trace", "trace_ref", "source"}
                else "terminal."
                if k in {"status", "error", "retest_status", "retest_summary"}
                else ""
            )
            self.assertEqual(path, "state." + owner + k)
            value = SPEC
            for part in path.split("."):
                self.assertIn(part, value)
                value = value[part]
        for field in (
            "candidates",
            "vulnerabilities",
            "conflicts",
            "brs_components",
            "brs_score_before",
        ):
            self.assertEqual(NODES["Judge"]["assign"]["state." + field], "Judge." + field)
        self.assertEqual(NODES["Red"]["assign"]["state.candidates"], "Red.attack_plans")
        self.assertEqual(
            SPEC["failure_route"]["before_judge"],
            {
                "state.candidates": "state.attack_plans",
                "state.vulnerabilities": [],
                "state.blue_patches": [],
            },
        )
        for field in ("candidates", "vulnerabilities"):
            self.assertEqual(NODES["Blue"]["bindings"][field], "Judge." + field)
        self.assertEqual(
            NODES[VERIFY]["bindings"],
            {
                "attack_before": "state.attack_before",
                "attack_after": "state.attack_after",
                "normal_user_scenarios": "state.normal_user_scenarios",
                "ux_threshold": "limits.min_ux",
            },
        )
        self.assertEqual(NODES[VERIFY]["context"]["random_seed"], "Start.request.random_seed")
        self.assertEqual(NODES["Start"]["assign"]["state.random_seed"], "Start.request.random_seed")
        self.assertEqual(NODES["Plans"]["filter"], "missing_evidence_code == READY")
        self.assertEqual(NODES["Blue"]["on_enter"]["state.round"], "state.retry_count + 1")
        self.assertEqual(
            NODES["Blue"]["on_ready"]["state.patch_version"],
            "next_version(Start.rule_version, state.round)",
        )
        self.assertEqual(set(SPEC["round_snapshot"]), required("round_snapshot"))
        self.assertIs(SPEC["round_snapshot"]["patch_applied"], True)
        self.assertEqual(
            SPEC["failure_route"]["before_judge_scores"]["state.brs_components"],
            dict.fromkeys(["exposure", "exploitability", "scope", "confidence"], "N/A"),
        )
        for key in DEFS[SIM + "_input"]["required"]:
            self.assertEqual(NODES[SIM]["bindings"][key], "plan." + SIM + "." + key)
            self.assertEqual(NODES["SimAfter"]["bindings"][key], "state.attack_after." + key)
        for key in DEFS[ESTIMATE + "_input"]["properties"]:
            if key == "loss_per_order_cents":
                self.assertEqual(
                    NODES["EstimateAfter"]["bindings"][key], "SimAfter.exploit_gain_cents"
                )
            else:
                self.assertEqual(NODES[ESTIMATE]["bindings"][key], "plan." + ESTIMATE + "." + key)
                self.assertEqual(
                    NODES["EstimateAfter"]["bindings"][key], "state.simulation_params." + key
                )
        self.assertEqual(
            NODES["calculate_risk_metrics"]["bindings"],
            {
                "financial_exposure_score": "state.brs_components.exposure",
                "exploitability_score": "state.brs_components.exploitability",
                "impact_scope_score": "state.brs_components.scope",
                "evidence_confidence_score": "state.brs_components.confidence",
            },
        )
        self.assertEqual(
            NODES["RiskAfter"]["bindings"],
            {
                "loss_before_cents": "state.max_loss_before_cents",
                "loss_after_cents": "EstimateAfter.max_loss_cents",
            },
        )
        self.assertEqual(
            NODES["Retest"]["bindings"]["max_loss_after_cents"], "EstimateAfter.max_loss_cents"
        )
        self.assertEqual(
            SPEC["guards"]["passed"],
            "retry_count < 2 AND retest_passed AND patch_effective AND post_patch_loss_cents == 0"
            " AND remaining_attack_paths is empty AND preserved * 5 >= total * 4"
            " AND ux_preservation_score >= 0.80 AND Retest.decision == passed",
        )
        self.assertEqual(
            SPEC["guards"]["priority"],
            ["node_failure", "UX_REGRESSION_FAILED", "passed", "retry", "MAX_RETRY_EXCEEDED"],
        )

    def test_m1_each_broken_binding_or_constant_success_fails(self):
        for fault in ("partition", "seed", "add_seed", "passed", "fallback"):
            changed = deepcopy(SPEC)
            nodes = changed["nodes"]
            if fault == "partition":
                nodes["Report"]["bindings"].update(
                    candidates="Judge.vulnerabilities", vulnerabilities="Judge.candidates"
                )
            elif fault == "seed":
                nodes[VERIFY]["context"]["random_seed"] = "Start.no_such_seed"
            elif fault == "add_seed":
                nodes[VERIFY]["bindings"]["random_seed"] = "Start.no_such_seed"
            elif fault == "fallback":
                nodes["Red"]["assign"].pop("state.candidates")
                nodes["Red"]["assign"]["state.candidates"] = "Judge.candidates"
            else:
                changed["guards"]["passed"] = "true"
            with self.subTest(fault=fault), patch.dict(globals(), SPEC=changed, NODES=nodes):
                result = type(self)("test_state_and_semantic_bindings").run()
                self.assertEqual(
                    (result.testsRun, len(result.failures), len(result.errors)), (1, 1, 0)
                )
