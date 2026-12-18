"""Funções compartilhadas pelas DAGs de ingestão da NVD (API 2.0).

Este módulo não importa o Airflow, então pode ser testado isoladamente
(veja tests/test_nvd_common.py).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
# A API 2.0 aceita no máximo 120 dias entre lastModStartDate e lastModEndDate
MAX_WINDOW = timedelta(days=120)
# Com API key: 50 requisições / 30 s. A NVD recomenda ~6 s entre chamadas.
SLEEP_BETWEEN_CALLS = 6
RETRY_STATUS = {403, 429, 500, 502, 503, 504}

CPE_RE = re.compile(r"cpe:2\.3:[aoh]:([^:]+):([^:]+):")
CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")


def iso_nvd(dt: datetime) -> str:
    """Formato aceito pela NVD: 2026-01-31T12:00:00.000Z (UTC)."""
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def parse_datetime(value: str) -> datetime:
    """Aceita ISO 8601 com ou sem fuso; sem fuso, assume UTC."""
    dt = datetime.fromisoformat(value.strip().strip("'\"").replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def windows(start: datetime, end: datetime, size: timedelta = MAX_WINDOW) -> Iterator[tuple[datetime, datetime]]:
    """Divide [start, end) em janelas de no máximo `size`."""
    current = start
    while current < end:
        window_end = min(current + size, end)
        yield current, window_end
        current = window_end


def build_session(api_key: str | None, contact: str | None = None) -> requests.Session:
    session = requests.Session()
    agent = "nvd-vuln-intelligence/2.0"
    if contact:
        agent += f" (contact: {contact})"
    session.headers.update({"Accept": "application/json", "User-Agent": agent})
    if api_key:
        session.headers["apiKey"] = api_key
    return session


def _get_with_retry(session: requests.Session, params: dict, attempts: int = 5) -> dict:
    for attempt in range(1, attempts + 1):
        response = session.get(NVD_URL, params=params, timeout=90)
        if response.status_code == 200:
            return response.json()
        if response.status_code not in RETRY_STATUS or attempt == attempts:
            # Falha explícita: a task fica FAILED e o cursor NÃO avança
            raise RuntimeError(f"NVD API {response.status_code} em {response.url}: {response.text[:300]}")
        time.sleep(min(SLEEP_BETWEEN_CALLS * 2**attempt, 120))
    raise AssertionError("inalcançável")


def fetch_window(session: requests.Session, start: datetime, end: datetime) -> Iterator[dict]:
    """Itera sobre todas as CVEs modificadas entre start e end (janela <= 120 dias)."""
    if end - start > MAX_WINDOW:
        raise ValueError("A janela da NVD não pode passar de 120 dias")
    start_index, total = 0, None
    while total is None or start_index < total:
        data = _get_with_retry(
            session,
            {
                "resultsPerPage": PAGE_SIZE,
                "startIndex": start_index,
                "lastModStartDate": iso_nvd(start),
                "lastModEndDate": iso_nvd(end),
            },
        )
        total = data.get("totalResults", 0)
        items = data.get("vulnerabilities", [])
        yield from items
        if not items:
            break
        start_index += len(items)
        time.sleep(SLEEP_BETWEEN_CALLS)


def parse_cve(item: dict) -> dict:
    """Extrai os campos tabulares de um item `vulnerabilities[]` da NVD."""
    cve = item.get("cve", {})
    raw = json.dumps(item, ensure_ascii=False)

    descriptions = cve.get("descriptions") or []
    description = next(
        (d.get("value") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value") if descriptions else None,
    )

    vendor = product = None
    match = CPE_RE.search(json.dumps(cve.get("configurations", [])))
    if match:
        vendor, product = match.group(1).capitalize(), match.group(2)
    elif cve.get("vulnStatus") == "Rejected":
        vendor = "Rejected"

    cwe = next(
        (
            d.get("value")
            for w in cve.get("weaknesses") or []
            for d in w.get("description") or []
            if str(d.get("value", "")).startswith("CWE-")
        ),
        None,
    )

    metrics = cve.get("metrics") or {}
    cvss = next((metrics[k][0].get("cvssData", {}) for k in CVSS_KEYS if metrics.get(k)), {})

    return {
        "cve_id": cve.get("id"),
        "descricao": description,
        "vendor": vendor or "Desconhecido",
        "produto": product,
        "status_vulnerabilidade": cve.get("vulnStatus"),
        "cwe_id": cwe,
        "base_score": cvss.get("baseScore"),
        "severidade": cvss.get("baseSeverity"),
        "vetor_ataque": cvss.get("attackVector"),
        "complexidade_ataque": cvss.get("attackComplexity"),
        "interacao_usuario": cvss.get("userInteraction"),
        "privilegios_necessarios": cvss.get("privilegesRequired"),
        "vetor_string_completo": cvss.get("vectorString"),
        "data_ultima_modificacao": cve.get("lastModified"),
        "json_original": raw,
    }


UPSERT_COLUMNS = (
    "cve_id",
    "descricao",
    "vendor",
    "status_vulnerabilidade",
    "cwe_id",
    "base_score",
    "severidade",
    "vetor_ataque",
    "complexidade_ataque",
    "interacao_usuario",
    "privilegios_necessarios",
    "vetor_string_completo",
    "data_ultima_modificacao",
    "json_original",
)

UPSERT_SQL = f"""
    INSERT INTO vulnerability.nvd_cves ({", ".join(UPSERT_COLUMNS)})
    VALUES %s
    ON CONFLICT (cve_id) DO UPDATE SET
        {", ".join(f"{c} = EXCLUDED.{c}" for c in UPSERT_COLUMNS if c != "cve_id")},
        data_coleta_airflow = CURRENT_TIMESTAMP
"""


def upsert_cves(conn, items: list[dict]) -> int:
    """Grava (insert/update) um lote de CVEs. Retorna a quantidade gravada."""
    from psycopg2.extras import execute_values

    rows = {}
    for item in items:
        parsed = parse_cve(item)
        if parsed["cve_id"]:
            rows[parsed["cve_id"]] = tuple(parsed[c] for c in UPSERT_COLUMNS)  # dedup no lote
    if not rows:
        return 0
    with conn.cursor() as cur:
        execute_values(cur, UPSERT_SQL, list(rows.values()), page_size=500)
    conn.commit()
    return len(rows)


def ingest_range(conn, session: requests.Session, start: datetime, end: datetime, on_window_done=None) -> int:
    """Ingere [start, end) em janelas de 120 dias; chama on_window_done(fim) após cada janela gravada."""
    total = 0
    for w_start, w_end in windows(start, end):
        batch: list[dict] = []
        for item in fetch_window(session, w_start, w_end):
            batch.append(item)
            if len(batch) >= PAGE_SIZE:
                total += upsert_cves(conn, batch)
                batch.clear()
        total += upsert_cves(conn, batch)
        print(f"Janela {iso_nvd(w_start)} -> {iso_nvd(w_end)} concluída ({total} CVEs até agora)")
        if on_window_done:
            on_window_done(w_end)
    return total
