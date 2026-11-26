"""Daily vulnerability priority pipeline.

    extract_kev ─┐
    extract_epss ├─> dbt_build (models + tests) ─> report
    extract_nvd ─┘

The three sources load in parallel; dbt only runs once all three landed,
and a failing dbt test fails the run so bad data never reaches the marts.
"""

import os
from datetime import datetime, timedelta

from airflow.providers.standard.operators.bash import BashOperator
from airflow.sdk import dag, task

DBT = os.getenv("DBT_BIN", "/opt/dbt_venv/bin/dbt")
DBT_DIR = os.getenv("DBT_DIR", "/opt/airflow/dbt")


@dag(
    dag_id="vuln_priority_pipeline",
    schedule="0 7 * * *",            # 07:00 UTC daily, after NVD/EPSS daily refresh
    start_date=datetime(2026, 11, 1),
    catchup=False,
    max_active_runs=1,
    default_args={"retries": 2, "retry_delay": timedelta(minutes=5)},
    tags=["security", "dbt", "portfolio"],
)
def vuln_priority_pipeline():

    @task
    def extract_kev():
        from ingestion import kev
        return kev.load()

    @task
    def extract_epss():
        from ingestion import epss
        return epss.load()

    @task(execution_timeout=timedelta(hours=2))
    def extract_nvd():
        from ingestion import nvd
        return nvd.load()

    dbt_build = BashOperator(
        task_id="dbt_build",
        bash_command=f"{DBT} build --project-dir {DBT_DIR} --profiles-dir {DBT_DIR}",
    )

    @task
    def report():
        from ingestion.db import connect
        with connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT priority_tier, priority_label, cves FROM marts.mart_priority_summary")
            for tier, label, n in cur.fetchall():
                print(f"{tier} {label:<17} {n:>7,}")

    [extract_kev(), extract_epss(), extract_nvd()] >> dbt_build >> report()


vuln_priority_pipeline()
