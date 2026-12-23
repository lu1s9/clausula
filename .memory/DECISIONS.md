# Cláusula — Decisiones de Arquitectura y Seguridad (ADRs)

## [2026-12] ADR-001: TypeScript estricto + PostgreSQL (`pgvector`) sin frameworks de RAG
- **Contexto / Problema:** Se busca aprender a profundidad cómo funciona un sistema RAG de producción aplicable a GRC y reutilizable en un stack Full-Stack moderno.
- **Decisión:** Implementar el pipeline directamente en TypeScript (`pnpm` + `zod`) y PostgreSQL con `pgvector` + Full-Text Search, sin abstracciones tipo LangChain o LlamaIndex.
- **Por qué / Trade-off:** Aunque un framework acelera prototipos iniciales, oculta detalles críticos (chunking, RRF, filtros SQL/ACL, manejo de prompts). Construirlo desde cero con SQL + llamadas directas da control total, mejor depuración y una base alineada al *Mainstream Production Stack*.

## [2026-12] ADR-002: Inferencia 100% local con Ollama en Apple Silicon M4 (16 GB)
- **Contexto / Problema:** Necesidad de experimentar e iterar sobre documentos GRC sin costos de API ni exposición de documentos a terceros.
- **Decisión:** Usar Ollama local con `bge-m3` para embeddings multilingües (~1.2 GB) y `qwen2.5:7b` (Q4_K_M, ~4.7 GB) para generación estructurada.
- **Por qué / Trade-off:** Cumple **Privacy by Design** (cero transferencia a terceros bajo LFPDPPP/LGPDPPSO/GDPR) y cabe cómodamente en 16 GB de memoria unificada junto con Docker/PostgreSQL (~6 GB Ollama + ~5–6 GB OS/Docker). El trade-off frente a modelos frontier en nube (ej. Gemini/Claude) es menor capacidad de razonamiento complejo, compensable con mejor *retrieval*, *grounding* y *Structured Outputs*.

## [2026-12] ADR-003: Document-Level ACL mediante Pre-Filtering en capa SQL
- **Contexto / Problema:** Un corpus GRC mezcla normativa pública, políticas internas e informes confidenciales de auditoría.
- **Decisión:** Enforzar control de acceso (RBAC/ACL) en la cláusula `WHERE` de PostgreSQL *antes* del ranking vectorial/léxico, nunca delegándolo al prompt del LLM ni al post-procesamiento.
- **Por qué / Trade-off:** Mitiga **BOLA (Broken Object Level Authorization)**, **OWASP LLM02 (Sensitive Information Disclosure)** y el problema de *Post-Filtering Starvation*. Requiere mantener sincronizados los metadatos de permisos durante el pipeline de ingesta.

## [2026-12] ADR-004: PostgreSQL `pgvector` (HNSW) + `tsvector` (GIN) con Defense in Depth en SQL
- **Contexto / Problema:** Necesitamos búsqueda semántica, coincidencia exacta de códigos normativos (`PR.DS-11`, `V4.1.3`), filtros relacionales/ACL y baja fricción operativa.
- **Decisión:** Unificar todo en PostgreSQL 16 + `pgvector` enlazado estrictamente a `127.0.0.1:5433`, usando índice HNSW (`vector_cosine_ops`), columna generada `search_tsv` combinando diccionario `'simple'` (Peso A para `clause_id`) + `'spanish'` (Pesos A/B/C para texto), e ingesta idempotente por `content_hash` SHA-256. Replicar la invariante `fail-closed` como `CHECK` constraint en SQL.
- **Por qué / Trade-off:** Evita la complejidad y riesgo de desincronización (*split-brain*) de mantener una Vector DB externa separada, manteniendo transacciones ACID. El trade-off (límite en decenas de millones de vectores) es irrelevante para escalas corporativas de GRC.

## [2026-12] ADR-005: Guardrails de 4 Capas contra OWASP LLM01/LLM02 y Audit Logs sin PII
- **Contexto / Problema:** Un System Prompt defensivo no garantiza inmunidad contra Indirect Prompt Injection (LLM01) ni evita fugas de PII (LFPDPPP/LGPDPPSO/ASVS V7.1.1) hacia prompts o logs.
- **Decisión:** Implementar Defense in Depth en 4 capas: (1) PII Masking determinista (CURP, RFC, email, teléfono, tarjeta Luhn) + Input Prompt Guard antes de tocar embeddings/LLM; (2) Pre-Filtering ACL en SQL; (3) Retrieval-Time Context Quarantine + Tag Escaping sobre chunks recuperados; (4) Verificación determinista de citas + tabla `grc_audit_logs` con `query_redacted` y 0 PII en crudo.
- **Por qué / Trade-off:** Las reglas heurísticas de Capa 1/3 añaden <2 ms de latencia y bloquean patrones clásicos sin costo de LLM, pero pueden ser evadidas por ataques semánticos sofisticados; por ello se complementan siempre con fronteras deterministas (ACL en SQL + principio de mínimo privilegio sin herramientas destructivas).

## [2026-12] ADR-006: Eval-Driven Development (EDD) con Separación Retrieval vs. LLM-as-a-Judge
- **Contexto / Problema:** Cambios en prompts o chunking pueden introducir regresiones silenciosas (ej. el sesgo hacia `partial` y respuestas negativas en `qwen2.5:7b` detectado en el Módulo 5).
- **Decisión:** Mantener un Golden Dataset versionado (`evals/golden-dataset.json`) con dos modos de ejecución: `pnpm eval:retrieval` (determinista, <1 s, Recall@4 + MRR + 0 ACL violations) y `pnpm eval` (end-to-end con LLM-as-a-Judge y 6 Quality Gates que fallan con exit code 1 en CI/CD).
- **Por qué / Trade-off:** Separar retrieval de generación permite diagnosticar la causa raíz en segundos. Usar `qwen2.5:7b` como juez local mantiene el laboratorio 100% offline/gratis, asumiendo *Self-Preference Bias* controlado (en producción se recomienda un modelo juez distinto y más capaz).

## [2026-12] ADR-007: Interfaz Web BFF en Next.js 15 App Router reutilizando el motor `src/` sin duplicación
- **Contexto / Problema:** Se requiere exponer `Cláusula` (RAG Clásico + Agentic RAG + Audit Logs) en una interfaz web alineada al *Mainstream Production Stack* sin romper los scripts CLI de estudio ni duplicar lógica.
- **Decisión:** Montar Next.js 15 App Router + Tailwind CSS v4 en `src/app/` con Route Handlers BFF (`/api/ask`, `/api/audit-logs`, `/api/health`), Pool Singleton en `src/db/singleton.ts`, `extensionAlias` en `next.config.ts` para resolver imports ESM `.js -> .ts`, cabeceras HTTP de seguridad y enlace estricto a `127.0.0.1:3000`.
- **Por qué / Trade-off:** Mantiene una única fuente de verdad para seguridad (PII Masking, ACL, Prompt Guard) en el servidor y deja el proyecto listo para evolucionar a producto real sustituyendo el simulador de rol de laboratorio por sesiones verificadas en servidor (Better Auth / OIDC).

## [2026-12] ADR-008: Arquitectura Dual Ollama/OpenRouter + Sesiones Demo Firmadas (HMAC-SHA256)
- **Contexto / Problema:** Al publicar `Cláusula` como portafolio en Vercel + Neon, necesitamos inferencia rápida en nube, un modelo Juez distinto para evitar *Self-Preference Bias* en `pnpm eval`, soporte `DATABASE_URL` con SSL y eliminar el `role` manipulable en el cuerpo de `POST /api/ask`.
- **Decisión:** Implementar abstracción dual (`src/llm/provider.ts` + `src/llm/openrouter.ts` vía `fetch` + Zod) con `LLM_PROVIDER`, `EMBED_PROVIDER` y `JUDGE_PROVIDER` independientes; añadir sesiones firmadas `HttpOnly` HMAC-SHA256 (`/api/auth/demo-session`), rechazar `role` en el body de `/api/ask` con Zod `.strict()`, y aislar `grc_audit_logs` por `session_id`.
- **Por qué / Trade-off:** Mantiene costo \$0 y ejecución offline con Ollama para quienes clonen el repo, ofrece velocidad (~1–2 s) y multi-modelo en producción con OpenRouter, y demuestra arquitectura anti-CWE-639 y privacidad multi-visitante sin fricción de registro.





