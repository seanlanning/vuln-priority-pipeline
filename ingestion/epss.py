"""EPSS: Exploit Prediction Scoring System.

Daily probability (0-1) that each CVE will be exploited in the next 30 days.
Published as one gzipped CSV covering every CVE (~300k rows), so we bulk-load
it with COPY into a staging table and swap it in inside one transaction.
"""

import csv
import gzip
import io
import os

import requests

from ingestion.db import connect, log_run

EPSS_URL = os.getenv(
    "EPSS_URL", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)


def fetch(url=EPSS_URL):
    r = requests.get(url, timeout=120)
    r.raise_for_status()
    return gzip.decompress(r.content).decode("utf-8")


def parse(text):
    """First line is a comment like '#model_version:v2025.03.14,score_date:2026-11-25T00:00:00Z'."""
    lines = text.splitlines()
    meta = {}
    if lines and lines[0].startswith("#"):
        for part in lines[0].lstrip("#").split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                meta[k.strip()] = v.strip()
        lines = lines[1:]
    score_date = (meta.get("score_date") or "")[:10] or None
    rows = []
    for rec in csv.DictReader(lines):
        try:
            rows.append((rec["cve"].strip().upper(), float(rec["epss"]), float(rec["percentile"]),
                         score_date, meta.get("model_version")))
        except (KeyError, ValueError):
            continue  # skip malformed lines rather than failing the whole load
    return rows, meta


def load(text=None):
    text = text or fetch()
    rows, meta = parse(text)
    buf = io.StringIO()
    w = csv.writer(buf)
    for r in rows:
        w.writerow(["" if x is None else x for x in r])
    buf.seek(0)

    with connect() as conn, conn.cursor() as cur:
        cur.execute("CREATE TEMP TABLE epss_stage (LIKE raw.epss INCLUDING DEFAULTS) ON COMMIT DROP")
        cur.copy_expert(
            "COPY epss_stage (cve_id, epss, percentile, score_date, model_version) "
            "FROM STDIN WITH (FORMAT csv, NULL '')", buf)
        cur.execute("TRUNCATE raw.epss")
        cur.execute("INSERT INTO raw.epss SELECT DISTINCT ON (cve_id) * FROM epss_stage ORDER BY cve_id")
        log_run(cur, "epss", len(rows), f"score_date {meta.get('score_date')}")
    print(f"EPSS: loaded {len(rows):,} scores (score_date {meta.get('score_date')})")
    return len(rows)
