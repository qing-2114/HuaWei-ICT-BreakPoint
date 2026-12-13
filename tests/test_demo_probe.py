import json

import httpx
import pytest

from tools import demo_probe as probe


def test_sample_failure_not_hidden(monkeypatch, capsys):
    def sample(url, business):
        if not business:
            raise httpx.ReadTimeout("private")
        return {"assets": {"index.html": "sha"}}

    monkeypatch.setattr(probe, "probe", sample)
    assert probe.monitor("private", 3, 0, True) == 1
    report = capsys.readouterr().out
    assert "private" not in report
    assert [json.loads(row)["ok"] for row in report.splitlines()] == [True, False, True]


def test_version_or_asset_drift(monkeypatch):
    samples = iter(["a", "b"])
    monkeypatch.setattr(probe, "probe", lambda *args: {"assets": {"index.html": next(samples)}})
    assert probe.monitor("", 2, 0, False) == 1
    with (
        httpx.Client(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"release_version": "other"})
            ),
            base_url="https://example.org",
        ) as client,
        pytest.raises(ValueError, match="version"),
    ):
        probe.inspect_console(client)


@pytest.mark.parametrize("value", ["", "http://example.org", "https://user:pw@other.org"])
def test_reject_untrusted_console(value):
    with pytest.raises(ValueError, match="runtime URL"):
        probe.probe(value)


def test_cross_region_receipts_match_public_console():
    import hashlib
    import math
    from datetime import datetime

    def load(name):
        data = (probe.ROOT / "docs" / f"{name}.jsonl").read_text(encoding="utf-8")
        return [json.loads(line) for line in data.splitlines()]

    early, late = load("public_console_v152"), load("public_console_v152_second")
    assert (len(early), len(late)) == (24, 30)
    reference = early[0]["assets"]
    for sample in early + late:
        assert sample["ok"] and sample["assets"] == reference and sample["version"] == "1.5.2"
    raw = json.dumps(reference, sort_keys=True, separators=(",", ":")).encode()
    prefix = hashlib.sha256(raw).hexdigest()[:30]
    rows = load("cross_region_v152")
    times = [datetime.fromisoformat(row["utc"]) for row in rows]
    assert times == sorted(set(times))
    assert [r["outcome"] for r in rows] == ["partial", "timeout", "passed", "passed", "passed"]
    assert len(rows[0]["http"]) == 6 and rows[0]["reason"] == "console_text_truncated"
    assert rows[1]["execution_ms"] == rows[1]["timeout_s"] * 1000
    for row in rows:
        assert math.ceil(row["execution_ms"]) == row["metered_ms"]
    for row in rows[2:]:
        assert row["timeout_s"] == 30 and 0 < row["ms"] <= row["execution_ms"] < 30000
        assert row["version"] == "1.5.2" and row["os"] == "Linux"
        assert row["http"] == [200, 200, 200, 200, 200, 404, 200, 200]
        assert row["assets_sha256_prefix"] == prefix
        assert row["bridge_configured"] is False and row["source"] == "LOCAL_REAL_MCP"
        assert row["exposure_before_cents"] == 8764800 and row["exposure_after_cents"] == 0
        assert row["ux"] == 0.8 and row["same_result"] is True
