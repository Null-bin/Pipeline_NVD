import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dags"))

import nvd_common as nc  # noqa: E402

SAMPLE = {
    "cve": {
        "id": "CVE-2026-0001",
        "vulnStatus": "Analyzed",
        "lastModified": "2026-02-01T10:00:00.000",
        "descriptions": [
            {"lang": "es", "value": "Descripción"},
            {"lang": "en", "value": "Remote code execution in Example Server."},
        ],
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                        "attackVector": "NETWORK",
                        "attackComplexity": "LOW",
                        "userInteraction": "NONE",
                        "privilegesRequired": "NONE",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                }
            ]
        },
        "configurations": [
            {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:microsoft:sql_server:2022:*:*:*:*:*:*:*"}]}]}
        ],
    }
}


def test_parse_cve_extracts_fields():
    row = nc.parse_cve(SAMPLE)
    assert row["cve_id"] == "CVE-2026-0001"
    assert row["descricao"].startswith("Remote code execution")  # prefere inglês
    assert row["vendor"] == "Microsoft"
    assert row["produto"] == "sql_server"
    assert row["cwe_id"] == "CWE-78"
    assert row["base_score"] == 9.8
    assert row["severidade"] == "CRITICAL"
    assert row["vetor_ataque"] == "NETWORK"
    assert row["data_ultima_modificacao"] == "2026-02-01T10:00:00.000"  # data da NVD, não da coleta


def test_parse_cve_prefers_cvss_v4():
    item = {
        "cve": {
            "id": "CVE-X",
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"baseScore": 5.0}}],
                "cvssMetricV40": [{"cvssData": {"baseScore": 8.7}}],
            },
        }
    }
    assert nc.parse_cve(item)["base_score"] == 8.7


def test_parse_cve_without_cpe_or_metrics():
    row = nc.parse_cve({"cve": {"id": "CVE-Y", "vulnStatus": "Rejected"}})
    assert row["vendor"] == "Rejected"
    assert row["base_score"] is None
    assert nc.parse_cve({"cve": {"id": "CVE-Z"}})["vendor"] == "Desconhecido"


def test_windows_respect_120_day_limit():
    start = datetime(2023, 1, 1, tzinfo=UTC)
    end = datetime(2024, 1, 1, tzinfo=UTC)
    parts = list(nc.windows(start, end))
    assert parts[0][0] == start and parts[-1][1] == end
    assert all(e - s <= nc.MAX_WINDOW for s, e in parts)
    assert all(parts[i][1] == parts[i + 1][0] for i in range(len(parts) - 1))


def test_fetch_window_rejects_large_range():
    start = datetime(2023, 1, 1, tzinfo=UTC)
    with pytest.raises(ValueError):
        next(nc.fetch_window(None, start, start + timedelta(days=121)))


def test_iso_and_parse_roundtrip():
    assert nc.iso_nvd(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == "2026-01-02T03:04:05.000Z"
    assert nc.parse_datetime('"2026-01-02T03:04:05Z"').tzinfo is not None
    assert nc.parse_datetime("2026-01-02T03:04:05").tzinfo == UTC


class FakeResponse:
    def __init__(self, status, payload=None):
        self.status_code, self._payload = status, payload or {}
        self.url, self.text = "https://nvd/test", "erro"

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)

    def get(self, *args, **kwargs):
        return self.responses.pop(0)


def test_retry_then_success(monkeypatch):
    monkeypatch.setattr(nc.time, "sleep", lambda s: None)
    session = FakeSession([FakeResponse(503), FakeResponse(200, {"totalResults": 0})])
    assert nc._get_with_retry(session, {}) == {"totalResults": 0}


def test_non_retryable_error_raises(monkeypatch):
    monkeypatch.setattr(nc.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError):
        nc._get_with_retry(FakeSession([FakeResponse(404)]), {})


def test_ingest_does_not_advance_cursor_on_failure(monkeypatch):
    monkeypatch.setattr(nc.time, "sleep", lambda s: None)
    advanced = []
    session = FakeSession([FakeResponse(404)])
    start = datetime(2026, 1, 1, tzinfo=UTC)
    with pytest.raises(RuntimeError):
        nc.ingest_range(None, session, start, start + timedelta(days=1), on_window_done=advanced.append)
    assert advanced == []
