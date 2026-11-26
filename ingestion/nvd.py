"""NIST National Vulnerability Database (NVD) API 2.0.

Incremental load: each run asks only for CVEs modified since the newest
`last_modified` already in the warehouse (first run backfills N days).
Also pulls every CVE flagged as in CISA KEV (`hasKev`) so older exploited
CVEs always have full details, even if they haven't changed recently.

Rate limits: 5 requests / 30s without a key, 50 / 30s with NVD_API_KEY.
"""

import os
import time
from datetime import datetime, timedelta, timezone

import psycopg2.extras
import requests

from ingestion.db import connect, log_run, upsert_json

NVD_URL = os.getenv("NVD_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
API_KEY = os.getenv("NVD_API_KEY")
PAGE_SIZE = 2000
MAX_WINDOW_DAYS = 120          # NVD rejects date ranges longer than 120 days
SLEEP = 0.7 if API_KEY else 6.5


def build_url(params):
    """NVD flag params (hasKev, noRejected) must be sent bare, with no '=value'."""
    parts = [k if v is None else f"{k}={requests.utils.quote(str(v), safe=':.')}" for k, v in params.items()]
    return f"{NVD_URL}?{'&'.join(parts)}"


def _get(params, retries=5):
    headers = {"apiKey": API_KEY} if API_KEY else {}
    url = build_url(params)
    for attempt in range(retries):
        r = requests.get(url, headers=headers, timeout=90)
        if r.status_code in (403, 429, 500, 502, 503, 504):
            wait = 2 ** attempt * 6
            print(f"NVD {r.status_code}, retrying in {wait}s")
            time.sleep(wait)
            continue
        r.raise_for_status()
        return r.json()
    raise RuntimeError(f"NVD request failed after {retries} retries: {params}")


def _paginate(params):
    start = 0
    while True:
        data = _get({**params, "startIndex": start, "resultsPerPage": PAGE_SIZE})
        for item in data.get("vulnerabilities", []):
            yield item["cve"]
        start += data.get("resultsPerPage", 0)
        if start >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
            break
        time.sleep(SLEEP)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def windows(start, end, max_days=MAX_WINDOW_DAYS):
    """Split [start, end] into chunks NVD will accept."""
    cur = start
    while cur < end:
        nxt = min(cur + timedelta(days=max_days), end)
        yield cur, nxt
        cur = nxt


def to_row(cve):
    lm = cve["lastModified"]
    lm = datetime.fromisoformat(lm.replace("Z", "+00:00"))
    if lm.tzinfo is None:
        lm = lm.replace(tzinfo=timezone.utc)
    return (cve["id"].upper(), lm, psycopg2.extras.Json(cve))


def _high_water_mark(cur):
    cur.execute("SELECT max(last_modified) FROM raw.nvd_cves")
    return cur.fetchone()[0]


def load(backfill_days=None, include_kev=True):
    backfill_days = int(backfill_days or os.getenv("NVD_BACKFILL_DAYS", "30"))
    now = datetime.now(timezone.utc)
    with connect() as conn, conn.cursor() as cur:
        hwm = _high_water_mark(cur)
    start = (hwm - timedelta(minutes=5)) if hwm else now - timedelta(days=backfill_days)

    total = 0
    batch = []

    def flush():
        nonlocal total, batch
        if batch:
            with connect() as conn, conn.cursor() as cur:
                total += upsert_json(cur, "raw.nvd_cves", batch, ["cve_id", "last_modified", "payload"])
            batch = []

    for a, b in windows(start, now):
        print(f"NVD: modified {a:%Y-%m-%d %H:%M} -> {b:%Y-%m-%d %H:%M}")
        for cve in _paginate({"lastModStartDate": _iso(a), "lastModEndDate": _iso(b), "noRejected": None}):
            batch.append(to_row(cve))
            if len(batch) >= 2000:
                flush()
        time.sleep(SLEEP)

    if include_kev:
        print("NVD: refreshing all KEV-listed CVEs")
        for cve in _paginate({"hasKev": None}):
            batch.append(to_row(cve))
            if len(batch) >= 2000:
                flush()
    flush()

    with connect() as conn, conn.cursor() as cur:
        log_run(cur, "nvd", total, f"since {start.isoformat()}")
    print(f"NVD: upserted {total:,} CVEs")
    return total
