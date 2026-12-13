import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

import pytest

from breakpoint_api.orchestrator import ChaosOrchestrator, OrchestratorError
from breakpoint_api.presets import PRESETS

MAIN = {
    field: PRESETS[0][field]
    for field in ("scenario_type", "raw_rule_text", "business_params", "random_seed")
}


@pytest.fixture
def engine():
    runner = ChaosOrchestrator()
    runner.MAX_SNAPSHOTS = 2
    runner.MAX_JOBS = 3
    try:
        yield runner
    finally:
        runner._executor.shutdown()


def submit(engine, body=MAIN):
    return engine.submit_job("attack", body)["job_id"]


def wait_for(engine, job_id):
    for _ in range(500):
        job = engine.get_job(job_id)
        assert "caller_scope" not in job and "finished_at" not in job
        if job["job_status"] in ("completed", "failed"):
            return job
        time.sleep(0.01)
    pytest.fail("task did not terminate")


def retest_body(a):
    return {
        "scenario_id": a["scenario_id"],
        "original_rule_version": a["rule_version"],
        "attack_snapshot_id": a["attack_snapshot_id"],
        "patches": a["blue_patches"],
        "random_seed": a["random_seed"],
        "idempotency_key": a["scenario_id"],
    }


def test_capacity_drops_oldest_completed_records(engine):
    ids = []
    for i in range(4):
        job_id = submit(engine, dict(MAIN, scenario_id=f"demo-{i}"))
        ids.append(job_id)
        attack = wait_for(engine, job_id)["result"]
        request = retest_body(attack)
        assert engine.run_retest(request)["retest_status"] == "passed"
        if not i:
            first = request
    assert len(engine._jobs) == 3
    assert len(engine._snapshots) == len(engine._generations) == len(engine._requests) == 2
    with pytest.raises(OrchestratorError) as missing:
        engine.get_job(ids[0])
    assert missing.value.code == "JOB_NOT_FOUND"
    with pytest.raises(OrchestratorError) as expired:
        engine.run_retest(first)
    assert expired.value.code == "SCENARIO_NOT_FOUND"
    assert engine.run_retest(request)["round_count"] == 1


def test_expiry_clears_completed_records_and_allows_new_snapshot(engine):
    job_id = submit(engine)
    old = wait_for(engine, job_id)["result"]
    request = retest_body(old)
    engine.run_retest(request)
    with patch("breakpoint_api.orchestrator.time") as clock:
        clock.monotonic.return_value = time.monotonic() + engine.RETENTION_SECONDS + 1
        with pytest.raises(OrchestratorError) as missing:
            engine.get_job(job_id)
        assert missing.value.status_code == 404
        with pytest.raises(OrchestratorError) as stale:
            engine.run_retest(request)
        assert stale.value.status_code == 404
        assert not (engine._requests or engine._generations or engine._snapshots or engine._jobs)
    fresh = engine.run_attack(dict(MAIN, scenario_id=old["scenario_id"]))
    assert fresh["attack_snapshot_id"] != old["attack_snapshot_id"]
    with pytest.raises(OrchestratorError) as conflict:
        engine.run_retest(request)
    assert conflict.value.code == "STALE_SNAPSHOT"


def test_busy_rejects_before_invalidating_snapshot_and_keeps_inflight(engine):
    engine.MAX_ACTIVE_JOBS = 1
    request = retest_body(engine.run_attack(MAIN))
    start, release = Event(), Event()

    def block(*args):
        start.set()
        assert release.wait(10)
        return {"done": True}

    with patch.object(engine, "_evaluate_attack", side_effect=block):
        job_id = submit(engine)
        try:
            assert start.wait(5)
            with pytest.raises(OrchestratorError) as busy:
                submit(engine, dict(MAIN, scenario_id=request["scenario_id"]))
            assert busy.value.status_code == 429
            assert engine.get_job(job_id)["job_status"] == "running"
        finally:
            release.set()
        assert wait_for(engine, job_id)["result"] == {"done": True}
    assert engine.run_retest(request)["retest_status"] == "passed"


def test_capacity_never_discards_active_retest(engine):
    first, second = engine.run_attack(MAIN), engine.run_attack(MAIN)
    request = retest_body(first)
    start, release = Event(), Event()
    original = engine._retest

    def block(*args):
        start.set()
        assert release.wait(10)
        return original(*args)

    with ThreadPoolExecutor() as pool, patch.object(engine, "_retest", side_effect=block):
        result = pool.submit(engine.run_retest, request)
        try:
            assert start.wait(5)
            engine.run_attack(MAIN)
            assert ("default", second["scenario_id"], "v1") not in engine._snapshots
        finally:
            release.set()
        assert result.result() == engine.run_retest(request)


def test_failed_attack_releases_slot_and_hides_internal_detail(engine):
    engine.MAX_ACTIVE_JOBS = 1
    with patch.object(engine, "_evaluate_attack", side_effect=ValueError("private")):
        job = wait_for(engine, submit(engine))
    assert job["job_status"] == "failed" and job["error"]["code"] == "INTERNAL_ERROR"
    assert "private" not in str(job)
    assert not engine._generations
    assert wait_for(engine, submit(engine))["job_status"] == "completed"
