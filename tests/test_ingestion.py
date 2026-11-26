"""Unit tests for source parsing. No database or internet needed."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ingestion import epss, kev, nvd

FIX = Path(__file__).parent / "fixtures"


def test_epss_parse_reads_metadata_and_skips_bad_rows():
    rows, meta = epss.parse((FIX / "epss_sample.csv").read_text())
    assert meta["model_version"] == "FIXTURE-NOT-REAL"
    assert rows[0][3] == "2026-11-25"
    assert all(r[0].startswith("CVE-") for r in rows)          # the 'BAD,ROW' line was skipped
    assert all(0 <= r[1] <= 1 and 0 <= r[2] <= 1 for r in rows)


def test_kev_rows_normalize_ids():
    cat = {"catalogVersion": "x", "vulnerabilities": [{"cveID": " cve-2024-0001 "}, {"cveID": ""}]}
    rows = kev.to_rows(cat)
    assert len(rows) == 1 and rows[0][0] == "CVE-2024-0001"


def test_kev_fixture_matches_catalog_shape():
    cat = json.loads((FIX / "kev_sample.json").read_text())
    assert len(kev.to_rows(cat)) == cat["count"]


def test_nvd_windows_never_exceed_120_days():
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(days=400)
    w = list(nvd.windows(start, end))
    assert w[0][0] == start and w[-1][1] == end
    assert all((b - a).days <= 120 for a, b in w)
    assert all(w[i][1] == w[i + 1][0] for i in range(len(w) - 1))   # no gaps


def test_nvd_to_row_parses_timestamp_as_utc():
    cve = json.loads(next((FIX / "nvd").glob("*.json")).read_text())
    cve_id, lm, _ = nvd.to_row(cve)
    assert cve_id == cve["id"] and lm.tzinfo is not None


def test_nvd_flags_sent_without_values():
    url = nvd.build_url({"hasKev": None, "startIndex": 0})
    assert url.endswith("?hasKev&startIndex=0")
