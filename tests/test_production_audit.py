import json

import pytest

from tools import production_audit as prod


@pytest.fixture
def archive():
    return json.loads(prod.ARCHIVE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def runner():
    prod.SnapshotTests.setUpClass()
    return prod.SnapshotTests()


def test_integration_receipts(archive):
    result = prod.audit(archive)
    assert result["counts"] == {"cases": 5, "calls": 35}
    rows = result["rows"]
    assert [len(r["record"]["receipts"]) for r in rows] == [7, 9, 19, 0, 0]
    assert [r["group"] for r in rows] == ["pass", "fail", "pass", "review", "reject"]
    assert rows[2]["report"]["merchant_loss_after_cents"] == 2301
    assert rows[1]["report"]["error"]["code"] == "MAX_RETRY_EXCEEDED"


@pytest.mark.parametrize(
    "field", ["trace", "response_sha256", "archive_sha256", "execution_id_sha256"]
)
def test_reject_duplicate_execution(archive, field):
    archive["16"][field] = archive["09"][field]
    with pytest.raises(ValueError, match=field):
        prod.audit(archive)


def test_reject_modified_metadata(archive):
    archive["09"]["time_ms"] += 1
    with pytest.raises(ValueError, match="archive digest"):
        prod.audit(archive)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("input_sha256", "0" * 64),
        ("output_sha256", "0" * 64),
        ("round", False),
        ("request_id", "unrelated"),
        ("plan_id", "other"),
        ("version", "0.0.0"),
    ],
)
def test_independent_receipt_substitutions(archive, runner, field, value):
    row = archive["01+04"]
    row["receipts"][0][field] = value
    with pytest.raises(ValueError, match=field):
        prod.reproduce("01+04", row, runner)


def test_missing_evidence_does_not_verify(archive, runner):
    row = archive["09"]
    row["receipts"] = archive["16"]["receipts"]
    with pytest.raises(ValueError, match="receipts"):
        prod.reproduce("09", row, runner)


def test_cross_library_rejected(archive, runner):
    row = archive["01+04"]
    row["knowledge"]["C"]["accepted"][0] = "A01"
    with pytest.raises(ValueError, match="04C"):
        prod.reproduce("01+04", row, runner)


def test_report_does_not_overwrite_archive(monkeypatch, tmp_path):
    path = tmp_path / "old.html"
    path.write_text("original", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["production_audit", "--html", str(path)])
    with pytest.raises(SystemExit) as exc:
        prod.main()
    assert exc.value.code == 2
    assert path.read_text(encoding="utf-8") == "original"
