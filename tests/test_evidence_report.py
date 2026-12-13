import json
import re

import pytest

from tools.evidence_report import make_payload, outcome, render


@pytest.mark.parametrize(
    ("status", "retest", "expected"),
    [
        ("completed", "passed", "pass"),
        ("needs_review", "failed", "fail"),
        ("failed", "not_run", "reject"),
        ("needs_review", "not_run", "review"),
    ],
)
def test_report_outcome(status, retest, expected):
    assert outcome({"status": status, "retest_status": retest}) == expected


def test_report_data_cannot_break_out_of_script():
    payload = {"title": "</script><script>example()</script>"}
    html = render(payload)
    assert payload["title"] not in html
    assert html.count("</script>") == 2
    assert "default-src 'none'" in html
    data = re.search(r'<script[^>]+id="data">(.+?)</script>', html, re.S)
    assert json.loads(data[1]) == payload


def test_missing_titles_are_rejected():
    with pytest.raises(ValueError, match="scenario names"):
        make_payload({}, {}, "")
