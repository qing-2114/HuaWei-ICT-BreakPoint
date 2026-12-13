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
