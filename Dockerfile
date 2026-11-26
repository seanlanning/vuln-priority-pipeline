FROM apache/airflow:3.4.0-python3.12

# dbt lives in its own virtualenv so its dependencies never clash with Airflow's.
USER root
RUN python -m venv /opt/dbt_venv \
 && /opt/dbt_venv/bin/pip install --no-cache-dir dbt-core==1.12.7 dbt-postgres==1.11.0 \
 && chown -R airflow: /opt/dbt_venv

USER airflow
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
