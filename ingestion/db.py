"""Postgres helpers shared by every loader."""

import os
from contextlib import contextmanager

import psycopg2
import psycopg2.extras


def conn_params():
    return dict(
        host=os.getenv("WAREHOUSE_HOST", "localhost"),
        port=int(os.getenv("WAREHOUSE_PORT", "5432")),
        dbname=os.getenv("WAREHOUSE_DB", "warehouse"),
        user=os.getenv("WAREHOUSE_USER", "postgres"),
        password=os.getenv("WAREHOUSE_PASSWORD", "postgres"),
    )


@contextmanager
def connect():
    conn = psycopg2.connect(**conn_params())
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def log_run(cur, source, rows, detail=None):
    cur.execute(
        "INSERT INTO raw.ingestion_log (source, rows_loaded, detail) VALUES (%s, %s, %s)",
        (source, rows, detail),
    )


def upsert_json(cur, table, rows, cols, conflict_col="cve_id", page_size=1000):
    """Idempotent bulk upsert: re-running a load never creates duplicates."""
    if not rows:
        return 0
    updates = ", ".join(f"{c} = EXCLUDED.{c}" for c in cols if c != conflict_col)
    sql = (
        f"INSERT INTO {table} ({', '.join(cols)}, _loaded_at) VALUES %s "
        f"ON CONFLICT ({conflict_col}) DO UPDATE SET {updates}, _loaded_at = now()"
    )
    template = "(" + ", ".join(["%s"] * len(cols)) + ", now())"
    psycopg2.extras.execute_values(cur, sql, rows, template=template, page_size=page_size)
    return len(rows)
