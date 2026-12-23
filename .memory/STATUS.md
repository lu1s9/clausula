# Cláusula — Estado del Proyecto

## Contexto
- **Tipo:** Proyecto personal de estudio y portafolio (Maestría en Seguridad de TI — GRC + AI Engineering).
- **Objetivo:** Construir paso a paso un sistema RAG de producción para **GRC (Governance, Risk, and Compliance)** sin frameworks mágicos, documentado como manual propio en `docs/`.
- **Stack definido:** TypeScript estricto + Next.js 15 App Router + Tailwind CSS v4 + Zod + PostgreSQL/`pgvector` (Docker) + Ollama local (`bge-m3` + `qwen2.5:7b`) en MacBook Air M4 (16 GB RAM).

## Estado Actual
- **Plan completo finalizado (Módulos 1 al 8B verificados) y registrado en `Bitacora-Dev` personal:**
  - **Fase 0–1 (Módulos 1–3):** Fundamentos, corpus GRC (5 docs), Structure-Aware Chunking + Breadcrumbs + SHA-256, PostgreSQL `pgvector` (HNSW) + `tsvector` (GIN) + ingesta idempotente con `bge-m3`.
  - **Fase 2 (Módulos 4–5):** Hybrid Search RRF en SQL con Pre-Filtering ACL + LLM Reranker + Grounding + Structured Outputs (Zod) + verificación determinista de citas + Streaming (TTFT).
  - **Fase 3 (Módulos 6–7):** 4 capas Defense in Depth (PII Masking determinista + boosters contextuales `curp:`/`rfc:`, Input Guard, Context Quarantine + Tag Escaping, Audit Logs sin PII en `grc_audit_logs`, Red-Team **5/5 PASS**) + Eval-Driven Development (`pnpm eval:retrieval` y `pnpm eval` **6/6 Quality Gates PASS**, Recall@4 `1.00`, MRR `1.00`, Status Accuracy `100%`, Faithfulness `5.00/5`).
  - **Fase 4 Bonus (Módulo 8A + 8B):**
    - **8A (`docs/08-agentic-rag.md`):** Agentic RAG con Ollama Tool Calling (`search_grc_clauses`, `get_clause_by_id`, `compare_policy_versions`) y Server-Side Identity Binding (OWASP LLM06 / Anti-BOLA).
    - **8B (`docs/08b-interfaz-web.md`):** Interfaz Web **Next.js 15 App Router + Tailwind CSS v4** (`src/app/`, `src/components/ClausulaWorkbench.tsx`), Route Handlers BFF (`/api/ask`, `/api/audit-logs`, `/api/health`), Singleton DB Pool y Security Headers. Verificado con `pnpm typecheck`, `pnpm build` y pruebas en vivo en `127.0.0.1:3000`.

## Próximos Pasos
1. **Fase P1 completada:** soporte dual Ollama + OpenRouter (chat, embeddings y judge independientes), `DATABASE_URL` para Neon, sesiones demo firmadas `HttpOnly` HMAC-SHA256 (`/api/auth/demo-session`), `/api/ask` sin `role` en body (`.strict()`), y `grc_audit_logs` aislado por `session_id`.
2. **Fase P2 completada:** ingesta de 4 PDFs oficiales reales (`lfpdppp.pdf`, `lgpdppso.pdf`, `nist-csf-2.0.pdf`, `owasp-asvs-5.0.0.pdf`) con `unpdf`, validación `%PDF-`, perfiles `mx-law-pdf` / `nist-pdf` / `owasp-pdf`, `page_number` + `source_url` en `grc_chunks` y enlace clicable `PDF p.N ↗` en la UI (`929` chunks indexados en 73 s; `Recall@4 = 1.00`, `MRR = 0.944`, `P50 = 44 ms`).
3. **Fase P3 completada:** Rate Limiting + Circuit Breaker diario Upstash Redis (`src/security/rate-limit.ts`), 14 tests unitarios (`pnpm test` — 14/14 PASS en 189 ms), GitHub Actions CI (`.github/workflows/ci.yml`), Dependabot (`.github/dependabot.yml`) y `README.md` de portafolio.
4. **Fase P4 (pendiente):** `git init`, auditoría de secretos/email Git, push a GitHub (`lu1s9/clausula`), poblar Neon con OpenRouter embeddings y desplegar en Vercel + subdominio propio.

## Bloqueos / Riesgos
- Sin bloqueos activos.
