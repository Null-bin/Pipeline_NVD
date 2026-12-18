# 🛡️ NVD Vulnerability Intelligence

[![ci](https://github.com/Null-bin/nvd-vuln-intelligence/actions/workflows/ci.yml/badge.svg)](https://github.com/Null-bin/nvd-vuln-intelligence/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

Pipeline em **Apache Airflow** que ingere todas as CVEs da **NVD (NIST) API 2.0** num **PostgreSQL**, enriquece com CVSS, CWE, vendor e produto, detecta exploits públicos, **prioriza o risco** e **roteia cada CVE para o squad responsável**.

Em produção, a base passou de **330 mil CVEs** (1999-2026).

## Arquitetura

```mermaid
flowchart LR
  NVD[(NVD API 2.0)] -->|nvd_backfill<br/>nvd_daily_update| PG[(PostgreSQL<br/>schema vulnerability)]
  CMDB[CMDB export CSV] -->|cmdb_asset_sync| PG
  PG --> VIEW[vw_vulnerability_intelligence<br/>prioridade + squad]
  VIEW --> OUT[Dashboards / tickets / SOAR]
```

## DAGs

| DAG | Agenda | O que faz |
|---|---|---|
| `nvd_backfill` | manual | Carga histórica a partir de uma data (parâmetro `start`), **retomável** via `NVD_BACKFILL_CURSOR` |
| `nvd_daily_update` | `@daily` | Incremental a partir de `NVD_LAST_RUN` |
| `cmdb_asset_sync` | `@daily` | Sincroniza o inventário de ativos (CSV do CMDB) com `vulnerability.assets` |

Toda a lógica de ingestão está em [`dags/nvd_common.py`](dags/nvd_common.py), sem dependência do Airflow e coberta por testes:

- Janelas de no máximo **120 dias**, limite imposto pela API.
- **Retry com backoff** para 403, 429 e 5xx, respeitando o rate limit da NVD.
- O cursor **só avança depois que a janela foi gravada**: se a API falhar, a task fica FAILED e nada é perdido.
- Upsert em lote (`execute_values`) com deduplicação.
- Extrai descrição em inglês, CVSS v4.0/3.1/3.0, CWE, vendor/produto (CPE) e a data de modificação da própria NVD.

## Inteligência (`vw_vulnerability_intelligence`)

**Prioridade**

| Status | Regra |
|---|---|
| 🚨 EMERGÊNCIA | Exploit/PoC público (Exploit-DB, Packet Storm, GitHub, Metasploit) **e** severidade HIGH/CRITICAL |
| 🔥 CRÍTICO | CRITICAL, explorável pela rede, sem interação do usuário |
| ⚠️ ALTO RISCO | HIGH ou CRITICAL |
| ✅ MONITORAMENTO | Demais |

**Roteamento por squad**

| Squad | Produtos |
|---|---|
| WORKPLACE | Windows 10/11, Chrome, Firefox, Edge, Office 365 |
| INFRA/DBA | Windows Server, SQL Server, Active Directory, SharePoint |
| CLOUD/SAAS | Azure, AWS, Dynamics, Entra ID |
| CREATIVE APPS | Adobe |
| DATA SERVICES | Oracle, MySQL, PostgreSQL, MongoDB |
| NETWORK/FIREWALL | Fortinet, Cisco, Palo Alto, Check Point |
| DEVOPS/SYSOPS | Azure DevOps, Terraform, Puppet, Jenkins, Ansible, GitLab, Kubernetes, Docker |
| DATAOPS | Airflow, Spark, Snowflake, Databricks, Data Factory, Kafka |
| SECOPS/APPSEC | Checkmarx, Veracode, SonarQube, Fortify, Acunetix |

O que não se encaixa em nenhum squad vai para *TI - Segurança da Informação*.

## Como rodar localmente

```bash
cp .env.example .env        # preencha VULNDB_PASSWORD, AIRFLOW_FERNET_KEY e NVD_API_KEY
docker compose up -d
```

- **Airflow:** http://localhost:8080. O usuário é `admin` e a senha está em `docker compose exec airflow cat standalone_admin_password.txt`.
- **PostgreSQL:** `localhost:5432`, banco `vulnerability`, usuário `airflow_sec`.
- O schema é criado automaticamente a partir de [`sql/`](sql) na primeira subida.
- Para o sync de ativos, coloque o export do CMDB em `data/ativos_export.csv`. A pasta está no `.gitignore` e nunca vai para o repositório.

Depois dispare `nvd_backfill` pela UI e ative `nvd_daily_update`.

## Estrutura

```
dags/
  nvd_common.py          # cliente NVD, parsing e upsert (testável sem Airflow)
  nvd_backfill.py
  nvd_daily_update.py
  cmdb_asset_sync.py
sql/
  01_extensions.sql      # pg_trgm
  02_schema_vulnerability.sql
tests/test_nvd_common.py
docker-compose.yml
```

## Segurança

- Nenhum segredo no código: a conexão e a API key chegam por variáveis de ambiente (`AIRFLOW_CONN_*`, `AIRFLOW_VAR_*`).
- Portas publicadas apenas em `127.0.0.1`.
- O CI executa ruff, pytest e carrega o schema num PostgreSQL 16 real, validando a view de priorização. As actions são fixadas por SHA, e o Dependabot está ativo.

## Licença

[MIT](LICENSE)
