"""Carga histórica manual (substitui as antigas dag_01 e dag_03).

Dispare pela UI informando `start` (ex.: 2023-01-01). A carga é retomável:
o progresso fica em NVD_BACKFILL_CURSOR, separado do cursor da carga diária.
"""

from datetime import UTC, datetime

from airflow import DAG
from airflow.models import Variable
from airflow.models.param import Param
from airflow.operators.python import PythonOperator

from nvd_common import build_session, ingest_range, parse_datetime

CURSOR = "NVD_BACKFILL_CURSOR"


def backfill(**context):
    from airflow.providers.postgres.hooks.postgres import PostgresHook

    requested = parse_datetime(context["params"]["start"])
    resume = Variable.get(CURSOR, default_var=None)
    start = max(requested, parse_datetime(resume)) if resume and not context["params"]["restart"] else requested
    end = datetime.now(UTC)

    session = build_session(
        Variable.get("NVD_API_KEY", default_var=None),
        Variable.get("NVD_CONTACT", default_var=None),
    )
    conn = PostgresHook(postgres_conn_id="postgres_vulnerability").get_conn()
    try:
        total = ingest_range(
            conn,
            session,
            start,
            end,
            on_window_done=lambda w_end: Variable.set(CURSOR, w_end.isoformat()),
        )
    finally:
        conn.close()
    print(f"Backfill concluído: {total} CVEs de {start} até {end}")


with DAG(
    dag_id="nvd_backfill",
    start_date=datetime(2026, 1, 1),
    schedule=None,
    catchup=False,
    max_active_runs=1,
    params={
        "start": Param("2023-01-01T00:00:00+00:00", type="string", description="Data inicial (ISO 8601)"),
        "restart": Param(False, type="boolean", description="Ignorar o cursor salvo e recomeçar de `start`"),
    },
    tags=["nvd", "cve", "security"],
) as dag:
    PythonOperator(task_id="backfill_nvd", python_callable=backfill)
