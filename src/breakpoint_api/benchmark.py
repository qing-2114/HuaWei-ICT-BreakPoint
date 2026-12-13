import json
import threading
from copy import deepcopy

from breakpoint_api.evidence import verify_evidence_records
from breakpoint_api.orchestrator import ChaosOrchestrator
from breakpoint_api.presets import PRESETS


def _evaluate_once() -> dict:
    runner = ChaosOrchestrator()
    cases = []
    all_verified = []
    candidate_total = 0
    patchable_total = 0
    regression_passed = 0
    ux_scores = []
    reduction_bps_list = []

    for preset in PRESETS:
        scope = f"bench-{preset['id']}"
        payload = {
            "scenario_id": preset["id"],
            "scenario_type": preset["scenario_type"],
            "raw_rule_text": preset["raw_rule_text"],
            "business_params": deepcopy(preset["business_params"]),
            "random_seed": preset["random_seed"],
            "execution_mode": "local_mcp",
        }
        if preset.get("synthetic_state") is not None:
            payload["synthetic_state"] = deepcopy(preset["synthetic_state"])
        attack = runner.run_attack(payload, caller_scope=scope)
        vulns = attack.get("vulnerabilities") or []
        cands = attack.get("candidates") or []
        all_verified.extend(vulns)
        candidate_total += len(cands)
        case_ev = verify_evidence_records(vulns)

        retest = None
        rounds_used = 0
        if attack.get("can_retest"):
            patchable_total += 1
            active_patches = attack["blue_patches"]
            for idx in range(2):
                rounds_used = idx + 1
                retest = runner.run_retest(
                    {
                        "scenario_id": attack["scenario_id"],
                        "attack_snapshot_id": attack["attack_snapshot_id"],
                        "original_rule_version": attack["rule_version"],
                        "patches": [
                            {
                                **({"plan_id": p["plan_id"]} if p.get("plan_id") else {}),
                                "target_rule_id": p["target_rule_id"],
                                "after_text": p["after_text"],
                            }
                            for p in active_patches
                        ],
                        "random_seed": attack["random_seed"],
                        "idempotency_key": f"bench-{preset['id']}-r{rounds_used}",
                    },
                    caller_scope=scope,
                )
                if retest["status"] == "completed" or not retest.get("can_retry"):
                    break
                active_patches = retest["next_patches"]
            if retest["status"] == "completed" and retest["retest_status"] == "passed":
                regression_passed += 1
            if isinstance(retest.get("ux_preservation_score"), (int, float)):
                ux_scores.append(retest["ux_preservation_score"])
            if isinstance(retest.get("exposure_reduction_bps"), int):
                reduction_bps_list.append(retest["exposure_reduction_bps"])

        cases.append(
            {
                "id": preset["id"],
                "category": preset["category"],
                "name": preset["name"],
                "attack_status": attack["status"],
                "verified_count": len(vulns),
                "candidate_count": len(cands),
                "evidence_complete_count": case_ev["complete_count"],
                "evidence_recalc_match_count": case_ev["recalc_match_count"],
                "retest_status": retest["retest_status"] if retest else "not_run",
                "rounds_used": rounds_used,
                "ux_preservation_score": retest["ux_preservation_score"] if retest else None,
                "exposure_reduction_bps": retest["exposure_reduction_bps"] if retest else None,
                "error_code": (
                    (retest.get("error") or {}).get("code")
                    if retest
                    else (attack.get("error") or {}).get("code")
                ),
            }
        )

    evidence_summary = verify_evidence_records(all_verified)
    verified_total = evidence_summary["total"]
    total_findings = verified_total + candidate_total
    return {
        "engine": "breakpoint_mcp 0.1.0",
        "preset_count": len(PRESETS),
        "metrics": {
            "evidence_completeness_rate": evidence_summary["completeness_rate"],
            "evidence_complete_count": evidence_summary["complete_count"],
            "evidence_recalc_match_rate": evidence_summary["recalc_match_rate"],
            "evidence_recalc_match_count": evidence_summary["recalc_match_count"],
            "verified_total": verified_total,
            "reproduction_rate": (
                round(verified_total / total_findings, 4) if total_findings else None
            ),
            "total_findings": total_findings,
            "regression_pass_rate": (
                round(regression_passed / patchable_total, 4) if patchable_total else None
            ),
            "regression_passed_count": regression_passed,
            "patchable_total": patchable_total,
            "min_ux_preservation_score": min(ux_scores) if ux_scores else None,
            "mean_ux_preservation_score": (
                round(sum(ux_scores) / len(ux_scores), 4) if ux_scores else None
            ),
            "mean_exposure_reduction_bps": (
                round(sum(reduction_bps_list) / len(reduction_bps_list))
                if reduction_bps_list
                else None
            ),
        },
        "cases": cases,
    }


_CACHED_BENCHMARK: dict | None = None
_BENCHMARK_LOCK = threading.Lock()


def run_benchmark(*, refresh: bool = False) -> dict:
    global _CACHED_BENCHMARK
    with _BENCHMARK_LOCK:
        if _CACHED_BENCHMARK is not None and not refresh:
            return deepcopy(_CACHED_BENCHMARK)
        first = _evaluate_once()
        second = _evaluate_once()
        reproducible = json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
        result = dict(first)
        result["metrics"] = dict(first["metrics"], reproducibility_verified=reproducible)
        _CACHED_BENCHMARK = deepcopy(result)
        return result
