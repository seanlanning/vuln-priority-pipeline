-- Raw landing tables. Sources land here untouched (JSON payloads kept whole),
-- and dbt does all parsing downstream so the raw layer can always be replayed.

CREATE SCHEMA IF NOT EXISTS raw;

CREATE TABLE IF NOT EXISTS raw.nvd_cves (
    cve_id         TEXT PRIMARY KEY,
    last_modified  TIMESTAMPTZ NOT NULL,
    payload        JSONB       NOT NULL,
    _loaded_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS nvd_cves_last_modified_idx ON raw.nvd_cves (last_modified);

CREATE TABLE IF NOT EXISTS raw.kev (
    cve_id           TEXT PRIMARY KEY,
    catalog_version  TEXT,
    payload          JSONB       NOT NULL,
    _loaded_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS raw.epss (
    cve_id         TEXT PRIMARY KEY,
    epss           NUMERIC(8,5) NOT NULL,
    percentile     NUMERIC(8,5) NOT NULL,
    score_date     DATE,
    model_version  TEXT,
    _loaded_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per ingestion run, so you can see what loaded and when.
CREATE TABLE IF NOT EXISTS raw.ingestion_log (
    id           BIGSERIAL PRIMARY KEY,
    source       TEXT        NOT NULL,
    rows_loaded  INTEGER     NOT NULL,
    detail       TEXT,
    run_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
