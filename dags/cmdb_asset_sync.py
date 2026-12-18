"""Sincroniza o inventário de ativos (export CSV do CMDB) com vulnerability.assets."""

import os
from datetime import datetime

from airflow import DAG
from airflow.operators.python import PythonOperator

CSV_PATH = os.environ.get("CMDB_CSV_PATH", "/opt/airflow/data/ativos_export.csv")
CSV_ENCODING = os.environ.get("CMDB_CSV_ENCODING", "cp1252")

# coluna do CSV -> coluna da tabela
COLUMN_MAP = {
    "Desabilitado": "desabilitado",
    "Fonte": "fonte",
    "Asset id": "asset_id",
    "Nome": "nome",
    "Tipo": "tipo",
    "Sigla": "sigla",
    "Serviço Vinculado": "servico_vinculado",
    "Descrição": "descricao",
    "Local": "local",
    "Área": "area",
    "Nome dos Responsáveis": "nome_dos_responsaveis",
    "Endereço IP": "endereco_ip",
    "Usuários": "usuarios",
    "Sistema Operacional Desatualizado": "sistema_operacional_desatualizado",
    "Legado": "legado",
    "Identificação Ambiente": "identificacao_ambiente",
    "Backup": "backup",
    "Monitoração Zabbix": "monitoracao_zabbix",
    "Monitoração Dynatrace": "monitoracao_dynatrace",
    "Data/Hora Entrada": "data_hora_entrada",
    "RVS Ativa": "rvs_ativa",
    "RVS Anotação": "rvs_anotacao",
    "Nível de Impacto para o Negócio": "nivel_impacto_negocio",
    "Ciclo de Vida do Serviço": "ciclo_vida_servico",
    "Sensibilidade dos Dados": "sensibilidade_dados",
    "Local de Hospedagem do Ambiente": "local_hospedagem_ambiente",
    "Segurança da Informação": "seguranca_informacao",
    "Localização Ativo": "localizacao_ativo",
    "Média Criticidade": "media_criticidade",
    "Faixa de Criticidade": "faixa_criticidade",
    "Identificador": "identificador",
}


def sync_cmdb_assets():
    import pandas as pd
    from airflow.providers.postgres.hooks.postgres import PostgresHook
    from psycopg2.extras import execute_values

    df = pd.read_csv(CSV_PATH, sep=",", encoding=CSV_ENCODING, dtype=str)
    missing = set(COLUMN_MAP) - set(df.columns)
    if missing:
        raise ValueError(f"Colunas ausentes no CSV: {sorted(missing)}")

    df = df[list(COLUMN_MAP)].rename(columns=COLUMN_MAP)
    df = df.dropna(subset=["asset_id"]).drop_duplicates(subset="asset_id", keep="last")
    df["data_hora_entrada"] = pd.to_datetime(df["data_hora_entrada"], dayfirst=True, errors="coerce")
    df["media_criticidade"] = pd.to_numeric(df["media_criticidade"].str.replace(",", ".", regex=False), errors="coerce")
    # NaN/NaT viram NULL (antes eram gravados como o texto "nan")
    df = df.astype(object).where(df.notna(), None)

    columns = list(COLUMN_MAP.values())
    updates = ", ".join(f"{c} = EXCLUDED.{c}" for c in columns if c != "asset_id")
    sql = f"""
        INSERT INTO vulnerability.assets ({", ".join(columns)}) VALUES %s
        ON CONFLICT (asset_id) DO UPDATE SET {updates}, hora_atualizacao = CURRENT_TIMESTAMP
    """

    conn = PostgresHook(postgres_conn_id="postgres_vulnerability").get_conn()
    try:
        with conn.cursor() as cur:
            execute_values(cur, sql, df.itertuples(index=False, name=None), page_size=500)
        conn.commit()
    finally:
        conn.close()
    print(f"{len(df)} ativos sincronizados a partir de {CSV_PATH}")


with DAG(
    dag_id="cmdb_asset_sync",
    start_date=datetime(2026, 1, 1),
    schedule="@daily",
    catchup=False,
    tags=["cmdb", "vulnerability"],
) as dag:
    PythonOperator(task_id="sync_ativos_cmdb", python_callable=sync_cmdb_assets)
