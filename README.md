# Vulnerability Patch Priority Pipeline

![CI](https://github.com/seanlanning/vuln-priority-pipeline/actions/workflows/ci.yml/badge.svg)

Thousands of new CVEs (publicly disclosed security vulnerabilities) are published every month, and a large share of them are rated "High" or "Critical." No security team can patch them all. This pipeline answers the question they actually face:

**Which vulnerabilities should we patch first?**

Every day it pulls **real data from three public sources**, combines them, and ranks every CVE into a patch-priority tier with a plain-English reason:

| Source | What it tells us |
|---|---|
| **NIST NVD** (National Vulnerability Database) | What the vulnerability is and how severe it *could* be (CVSS score) |
| **CISA KEV** (Known Exploited Vulnerabilities) | Whether attackers are **confirmed** to be using it right now |
| **EPSS** (Exploit Prediction Scoring System) | The **probability** it gets exploited in the next 30 days |

CVSS alone flags a large share of CVEs as High or Critical, while only a small fraction are ever exploited. Layering in KEV and EPSS shrinks the "urgent" list to the vulnerabilities that actually get used.

## Latest live run

![Live run results](results/live-results.png)

Real data, real run (Dec 2026): **12,214** CVEs scored. **1,373** are rated CRITICAL by CVSS, yet **526 (38%)** of those show no sign of exploitation, while **1,825** confirmed-exploited CVEs (364 tied to ransomware) go straight to P1. Full numbers, including the top 10 to patch now, are in [results/SUMMARY.md](results/SUMMARY.md). Re-run any time from **Actions → Live run → Run workflow**.

## Architecture

```mermaid
flowchart LR
    NVD[NIST NVD API 2.0] --> E1[extract_nvd<br/>incremental]
    KEV[CISA KEV JSON] --> E2[extract_kev]
    EPSS[EPSS daily CSV] --> E3[extract_epss<br/>bulk COPY]
    E1 & E2 & E3 --> RAW[(Postgres<br/>raw schema<br/>JSONB)]
    RAW --> STG[dbt staging<br/>parse + clean]
    STG --> MARTS[dbt marts<br/>priority tiers]
    MARTS --> T{dbt tests}
    subgraph Airflow DAG - daily
    E1
    E2
    E3
    STG
    MARTS
    T
    end
```

**Stack:** Python · Apache Airflow 3 · PostgreSQL 16 · dbt · Docker Compose · GitHub Actions CI

## Priority tiers

| Tier | Label | Rule |
|---|---|---|
| **P1** | Patch now | Confirmed exploited in the wild (in CISA KEV) |
| **P2** | Patch this week | EPSS ≥ 10%, **or** CVSS ≥ 9.0 with EPSS ≥ 1% |
| **P3** | Patch this month | CVSS ≥ 7.0 (high or critical) |
| **P4** | Backlog | Everything else |

Each CVE also gets a **0–100 risk score** for sorting inside a tier, and a `priority_reason` like:

> *Exploited in the wild (CISA KEV); Used in ransomware; EPSS 94.1% chance of exploitation in 30 days; CVSS 9.8 critical*

The thresholds are dbt variables (`p2_epss_threshold`, `p2_epss_critical_threshold`), so they can be tuned without touching the SQL.

## Data engineering highlights

- **Incremental loading:** NVD is pulled by `lastModified` high-water mark, split into ≤120-day windows (an API limit), paginated, with rate limiting and exponential-backoff retries.
- **Idempotent loads:** every loader upserts on `cve_id`, so re-running never duplicates data. EPSS (~300k rows) is bulk-loaded with `COPY` into a temp table and swapped in within one transaction.
- **Raw JSON preserved:** source records land untouched as `JSONB`. All parsing happens in dbt with `jsonb_path_query`, so the raw layer can always be replayed.
- **Messy-data handling:** NVD can attach several CVSS versions (v2, v3.0, v3.1, v4.0) from different scorers. A dbt macro picks one consistently (NIST's primary score first, newest version first). Rejected CVEs are filtered out, and malformed EPSS rows are skipped instead of failing the load.
- **Tested:** 30 dbt models and data tests (uniqueness, ranges, accepted values, plus business rules such as *every KEV CVE must be P1*), Python unit tests, and source freshness checks.
- **CI:** GitHub Actions spins up Postgres, loads offline fixture data and runs the full `dbt build` on every push.

## Data model

| Layer | Model | Grain |
|---|---|---|
| raw | `raw.nvd_cves`, `raw.kev`, `raw.epss`, `raw.ingestion_log` | one row per CVE / per run |
| staging | `stg_nvd__cves`, `stg_kev__vulns`, `stg_epss__scores` | one clean row per CVE |
| marts | **`fct_vuln_priority`** | one row per CVE with tier, score and reason |
| marts | `mart_priority_summary` | one row per tier (dashboard headline) |
| marts | `mart_vendor_risk` | one row per vendor |
| marts | `mart_critical_but_unlikely` | "critical" CVEs with no exploitation signal, i.e. the noise CVSS alone creates |

## Run it

You need **Docker Desktop**.

```bash
git clone https://github.com/seanlanning/vuln-priority-pipeline.git
cd vuln-priority-pipeline
cp .env.example .env          # optional: add a free NVD API key for faster loads
docker compose up -d --build
```

1. Open **http://localhost:8080** (Airflow, no login needed locally).
2. Open the `vuln_priority_pipeline` DAG and click **Trigger**.
3. The first run backfills 30 days of NVD changes plus every KEV CVE. Without an API key, expect 10–20 minutes because of NVD's rate limit.

Query the results on `localhost:5433` (user and password `postgres`, database `warehouse`):

```sql
-- Top 20 things to patch right now
select cve_id, priority_tier, risk_score, vendor, product, priority_reason
from marts.fct_vuln_priority
order by risk_score desc
limit 20;

-- How much does EPSS + KEV shrink the "critical" pile?
select * from marts.mart_priority_summary;
select count(*) as critical_but_unlikely from marts.mart_critical_but_unlikely;
```

Run tests locally without Docker:

```bash
pip install -r requirements-dev.txt
pytest -q tests
```

## Notes

- All three sources are public. NVD and KEV are U.S. government data, and EPSS is published by FIRST.org.
- `tests/fixtures/` holds real NVD and KEV records so CI runs offline. **The EPSS values in the fixtures are made up** (labeled `FIXTURE-NOT-REAL`) because they exist only to exercise the pipeline in CI.
- The tiering is a portfolio example of risk-based prioritization, not a replacement for an organization's own asset context.

## Next steps

- Join against an asset inventory (which CVEs affect software *we* run)
- Keep daily EPSS history to alert on sudden probability spikes
- Dashboard on `fct_vuln_priority` (Metabase or Superset)

