"""Atualização incremental diária a partir do cursor NVD_LAST_RUN."""

from datetime import UTC, datetime, timedelta

from airflow import DAG
from airflow.models import Variable
from airflow.operators.python import PythonOperator

from nvd_common import build_session, ingest_range, parse_datetime

CURSOR = "NVD_LAST_RUN"


def fetch_nvd_daily():
    from airflow.providers.postgres.hooks.postgres import PostgresHook

    default_start = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    start = parse_datetime(Variable.get(CURSOR, default_var=default_start))
    end = datetime.now(UTC)

    session = build_session(
        Variable.get("NVD_API_KEY", default_var=None),
        Variable.get("NVD_CONTACT", default_var=None),
    )
    conn = PostgresHook(postgres_conn_id="postgres_vulnerability").get_conn()
    try:
        # O cursor só avança depois que cada janela foi gravada com sucesso
        total = ingest_range(
            conn,
            session,
            start,
            end,
            on_window_done=lambda w_end: Variable.set(CURSOR, w_end.isoformat()),
        )
    finally:
        conn.close()
    print(f"{total} CVEs atualizadas entre {start} e {end}")


with DAG(
    dag_id="nvd_daily_update",
    start_date=datetime(2026, 1, 1),
    schedule="@daily",
    catchup=False,
    max_active_runs=1,
    default_args={"retries": 2, "retry_delay": timedelta(minutes=10)},
    tags=["nvd", "cve", "security"],
) as dag:
    PythonOperator(task_id="fetch_daily_cves", python_callable=fetch_nvd_daily)
