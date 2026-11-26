"""CLI entry point.

    python -m ingestion.run all
    python -m ingestion.run kev
    python -m ingestion.run nvd --backfill-days 60
    python -m ingestion.run fixtures tests/fixtures      # offline sample data (used by CI)
"""

import argparse
import glob
import json
import os

from ingestion import epss, kev, nvd
from ingestion.db import connect, upsert_json


def load_fixtures(path):
    """Load the checked-in sample files so the pipeline runs with no internet."""
    kev.load(json.load(open(os.path.join(path, "kev_sample.json"))))
    epss.load(open(os.path.join(path, "epss_sample.csv")).read())
    rows = [nvd.to_row(json.load(open(f))) for f in sorted(glob.glob(os.path.join(path, "nvd", "*.json")))]
    with connect() as conn, conn.cursor() as cur:
        n = upsert_json(cur, "raw.nvd_cves", rows, ["cve_id", "last_modified", "payload"])
    print(f"NVD (fixtures): loaded {n} CVEs")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source", choices=["all", "kev", "epss", "nvd", "fixtures"])
    p.add_argument("path", nargs="?", default="tests/fixtures")
    p.add_argument("--backfill-days", type=int, default=None)
    a = p.parse_args()

    if a.source == "fixtures":
        return load_fixtures(a.path)
    if a.source in ("all", "kev"):
        kev.load()
    if a.source in ("all", "epss"):
        epss.load()
    if a.source in ("all", "nvd"):
        nvd.load(backfill_days=a.backfill_days)


if __name__ == "__main__":
    main()
