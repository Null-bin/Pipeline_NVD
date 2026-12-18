-- Executado antes do schema (ordem alfabética do docker-entrypoint-initdb.d).
-- pg_trgm é usado pelo índice GIN de busca textual em nvd_cves.descricao.
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;
