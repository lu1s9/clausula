-- Cláusula — Esquema Base de PostgreSQL + pgvector + Full-Text Search
-- Idempotente: seguro de re-ejecutar en cada arranque o migración.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS grc_chunks (
  chunk_id TEXT PRIMARY KEY,
  doc_id TEXT NOT NULL,
  title TEXT NOT NULL,
  framework TEXT NOT NULL,
  version TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'superseded', 'draft')),
  effective_date DATE NOT NULL,
  classification TEXT NOT NULL CHECK (classification IN ('public', 'internal', 'confidential')),
  allowed_roles TEXT[] NOT NULL CHECK (cardinality(allowed_roles) >= 1),
  clause_id TEXT,
  section_path TEXT NOT NULL,
  chunk_index INTEGER NOT NULL CHECK (chunk_index >= 0),
  content TEXT NOT NULL,
  contextualized_content TEXT NOT NULL,
  estimated_tokens INTEGER NOT NULL CHECK (estimated_tokens > 0),
  content_hash CHAR(64) NOT NULL,
  embedding_model TEXT NOT NULL,
  -- 1024 dimensiones para bge-m3 (si cambias de modelo, debes re-indexar)
  embedding vector(1024) NOT NULL,
  -- Índice léxico híbrido:
  --   'simple' (Peso A) preserva códigos exactos como PR.DS-11, V4.1.3, AUD-2026-01
  --   'spanish' (Pesos A/B/C) aplica stemming y stop-words al lenguaje natural
  search_tsv tsvector GENERATED ALWAYS AS (
    setweight(to_tsvector('simple', coalesce(clause_id, '')), 'A') ||
    setweight(to_tsvector('spanish', coalesce(title, '')), 'A') ||
    setweight(to_tsvector('spanish', coalesce(section_path, '')), 'B') ||
    setweight(to_tsvector('spanish', coalesce(content, '')), 'C')
  ) STORED,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  -- Defense in Depth (Fail-Closed también en la capa de datos):
  CONSTRAINT chk_confidential_no_empleado
    CHECK (NOT (classification = 'confidential' AND 'empleado' = ANY(allowed_roles)))
);

-- Índice vectorial ANN (HNSW) con Cosine Distance (<=>)
CREATE INDEX IF NOT EXISTS idx_grc_chunks_embedding_hnsw
  ON grc_chunks USING hnsw (embedding vector_cosine_ops)
  WITH (m = 16, ef_construction = 64);

-- Índice invertido GIN para búsqueda léxica Full-Text Search
CREATE INDEX IF NOT EXISTS idx_grc_chunks_search_tsv
  ON grc_chunks USING GIN (search_tsv);

-- Índice GIN para filtrado Pre-Retrieval de Document-Level ACL (allowed_roles)
CREATE INDEX IF NOT EXISTS idx_grc_chunks_allowed_roles
  ON grc_chunks USING GIN (allowed_roles);

-- Índice B-Tree para filtros frecuentes de vigencia y marco normativo
CREATE INDEX IF NOT EXISTS idx_grc_chunks_status_framework
  ON grc_chunks (status, framework);
