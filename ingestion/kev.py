"""CISA Known Exploited Vulnerabilities (KEV) catalog.

Vulnerabilities CISA has confirmed are being exploited in the wild.
Full catalog is small (~2k rows), so every run reloads it completely.
"""

import os

import psycopg2.extras
import requests

from ingestion.db import connect, log_run, upsert_json

KEV_URL = os.getenv(
    "KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)


def fetch(url=KEV_URL):
    r = requests.get(url, timeout=60)
    r.raise_for_status()
    return r.json()


def to_rows(catalog):
    version = catalog.get("catalogVersion")
    return [
        (v["cveID"].strip().upper(), version, psycopg2.extras.Json(v))
        for v in catalog["vulnerabilities"]
        if v.get("cveID")
    ]


def load(catalog=None):
    catalog = catalog or fetch()
    rows = to_rows(catalog)
    with connect() as conn, conn.cursor() as cur:
        n = upsert_json(cur, "raw.kev", rows, ["cve_id", "catalog_version", "payload"])
        log_run(cur, "kev", n, f"catalog {catalog.get('catalogVersion')}")
    print(f"KEV: loaded {n} vulnerabilities (catalog {catalog.get('catalogVersion')})")
    return n
