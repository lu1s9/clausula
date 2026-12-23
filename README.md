# Cláusula — GRC Hybrid RAG & Agentic Compliance Workbench

Sistema de **Retrieval-Augmented Generation (RAG) Híbrido** y **Agentic RAG** construido desde cero (**sin frameworks mágicos** como LangChain o LlamaIndex) en **TypeScript estricto**, **Next.js 15 App Router**, **PostgreSQL + `pgvector`** y arquitectura dual **Ollama local (100% offline / \$0)** + **OpenRouter (producción en nube)**.

Diseñado para **GRC (Governance, Risk, and Compliance)**: indexa leyes y estándares reales en PDF (**NIST CSF 2.0**, **OWASP ASVS 5.0.0**, **LFPDPPP** y **LGPDPPSO**) junto con políticas versionadas (`v1.0` obsoleta vs. `v2.0` vigente) e informes confidenciales de auditoría, aplicando controles verificables de **OWASP Top 10 for LLMs**, **OWASP ASVS**, **ISO/IEC 27001** y **NIST AI RMF**.

---

## Arquitectura

```mermaid
flowchart LR
    subgraph OFFLINE["Pipeline Offline (Ingesta Idempotente)"]
        DOCS["Markdown + PDFs Oficiales<br/>(NIST CSF 2.0, OWASP ASVS,<br/>LFPDPPP, LGPDPPSO)"] --> PARSE["Magic Bytes %PDF- + Zod Fail-Closed<br/>Structure-Aware Chunking + Breadcrumbs"]
        PARSE --> GATE["OWASP LLM04 Gate<br/>+ SHA-256 Content Hash"]
        GATE --> EMB["Embeddings (1024 dims)<br/>Ollama bge-m3 | OpenRouter"]
        EMB --> PG[("PostgreSQL 16 + pgvector<br/>HNSW + tsvector GIN + ACL GIN")]
    end

    subgraph ONLINE["Pipeline Online (Next.js App Router BFF)"]
        UI["Workbench UI<br/>(Cookie HttpOnly HMAC-SHA256)"] --> RL["Upstash Redis Rate Limit<br/>+ Daily Circuit Breaker (LLM10)"]
        RL --> L1["Capa 1: PII Masking (DLP)<br/>+ Direct Prompt Guard (LLM01)"]
        L1 --> L2["Capa 2: SQL Pre-Filtering ACL<br/>Hybrid Search (pgvector + tsvector RRF)"]
        L2 --> L3["Capa 3: Context Quarantine<br/>+ Tag Escaping"]
        L3 --> L4["Capa 4: RAG Clásico (Zod JSON)<br/>o Agentic RAG (Readonly Tools)"]
        L4 --> AUDIT[("grc_audit_logs<br/>Aislado por session_id · 0 PII")]
    end

    PG -.-> L2
```

---

## Benchmarks y Evidencia Empírica

| Dimensión | Métrica verificada | Detalle |
| :--- | :--- | :--- |
| **Escala de Corpus Real** | **929 chunks** (8 docs activos + 1 `superseded`) | 4 PDFs oficiales completos + 5 políticas/extractos Markdown (`pageNumber` + enlace directo `#page=N`). |
| **Retrieval (40× escala)** | **Recall@4 = `1.00`** · **MRR = `0.944`** | Hybrid Search RRF ($k=60$) con diccionario `'simple'` Peso A para códigos (`PR.DS-11`, `ART-21`, `V4.1.3`) + `'spanish'`. |
| **Latencia Retrieval** | **P50 = `44 ms`** · **P95 = `106 ms`** | PostgreSQL `pgvector` HNSW + `tsvector` GIN en una sola consulta SQL con CTEs. |
| **Eval-Driven Development** | **6/6 Quality Gates PASS** | `Status Accuracy: 58.3% → 100%`, `Citation Accuracy: 100%`, `Faithfulness: 5.00/5` (**LLM-as-a-Judge**). |
| **Red-Team Seguridad** | **5/5 PASS** (`pnpm demo:security`) | Direct Injection bloqueado en 2 ms (`0 ms` LLM), Indirect Injection en cuarentena, 5 tipos de PII redactados, 0 fugas BOLA, 0 PII en BD. |

---

## Controles de Seguridad y Cumplimiento Implementados

| Estándar / Riesgo | Control técnico en el código |
| :--- | :--- |
| **OWASP API1 / ASVS V4.1.3 (BOLA)** | Pre-Filtering `WHERE $role = ANY(allowed_roles)` dentro de los CTEs SQL antes del ranking (evita fugas y *Post-Filtering Starvation*). |
| **CWE-639 (Role Tampering)** | Sesiones demo firmadas con **HMAC-SHA256** (`HttpOnly; SameSite=Lax; Secure`) en [`src/security/session.ts`](src/security/session.ts). `POST /api/ask` rechaza cualquier campo `role` en el body (`.strict()`). |
| **OWASP LLM01 (Prompt Injection)** | Defensa en 4 capas: Input Guardrail temprano, delimitadores `<SOURCE>`, *Tag Escaping* y **Context Quarantine** antes del LLM ([`src/security/prompt-guard.ts`](src/security/prompt-guard.ts)). |
| **OWASP LLM02 / LFPDPPP / LGPDPPSO** | **PII Masking determinista + Context-Aware Boosters** (EMAIL, CURP, RFC, tarjeta validada con Luhn, teléfono) antes de embeddings, LLM y logs ([`src/security/pii.ts`](src/security/pii.ts)). |
| **OWASP LLM04 / CWE-434** | Validación **Zod Fail-Closed** + `CHECK` constraint en SQL + verificación de *magic bytes* `%PDF-` y escaneo anti-inyección en ingesta. |
| **OWASP LLM06 (Excessive Agency)** | Herramientas agénticas 100% `readonly` con **Server-Side Identity Binding** (el LLM nunca recibe ni controla el parámetro `role`) y `maxSteps = 4`. |
| **OWASP LLM10 (Unbounded Consumption)** | Rate Limiting por cliente + **Circuit Breaker global diario** vía Upstash Redis REST API ([`src/security/rate-limit.ts`](src/security/rate-limit.ts)). |
| **ISO/IEC 27001 / ASVS V7.1.1** | Tabla `grc_audit_logs` aislada por `session_id` con `query_redacted` y **0 bytes de PII en crudo**. |

---

## Inicio Rápido

### Modo 1: 100% Local y Gratuito (Docker + Ollama)

Requisitos: Node.js 22+, `pnpm`, Docker y Ollama con `bge-m3` y `qwen2.5:7b`.

```bash
# 1. Instalar dependencias y preparar entorno
pnpm install
cp .env.example .env

# 2. Levantar PostgreSQL 16 + pgvector (enlazado solo a 127.0.0.1:5433)
docker compose up -d --wait

# 3. Descargar los 4 PDFs oficiales públicos e ingestar todo el corpus
pnpm corpus:download-pdfs
pnpm ingest

# 4. Levantar la interfaz web Next.js 15
pnpm dev
# Abre http://127.0.0.1:3000
```

### Modo 2: Producción en Nube (Vercel + Neon + OpenRouter + Upstash Redis)

Configura estas variables en Vercel (ver [`.env.example`](.env.example)):
- `DATABASE_URL` — PostgreSQL con extensión `pgvector` en **Neon** (`sslmode=require`).
- `LLM_PROVIDER=openrouter`, `OPENROUTER_API_KEY` (con *Credit Limit* en OpenRouter), `OPENROUTER_CHAT_MODEL=google/gemini-3.5-flash-lite`, `OPENROUTER_EMBED_MODEL=openai/text-embedding-3-small`, `OPENROUTER_JUDGE_MODEL=anthropic/claude-haiku-5.5`.
- `SESSION_SECRET` — Secreto aleatorio (`openssl rand -hex 32`).
- `UPSTASH_REDIS_REST_URL` y `UPSTASH_REDIS_REST_TOKEN` — Rate Limiting y Circuit Breaker diario.
- Ejecuta `pnpm corpus:download-pdfs && pnpm ingest` apuntando a `DATABASE_URL` para poblar Neon.

---

## Comandos del Proyecto

| Comando | Propósito |
| :--- | :--- |
| `pnpm dev` | Interfaz web Next.js 15 (`http://127.0.0.1:3000`) |
| `pnpm test` | Suite de tests unitarios de seguridad y core (`node:test`) |
| `pnpm typecheck` | Verificación estricta de TypeScript (`tsc --noEmit`) |
| `pnpm build` | Build de producción Next.js 15 |
| `pnpm corpus:download-pdfs` | Descarga y valida (`%PDF-`) los 4 PDFs normativos públicos |
| `pnpm ingest` | Ingesta idempotente (SHA-256) hacia PostgreSQL + `pgvector` |
| `pnpm demo:chunking` | Comparativa Naive Fixed-Size vs. Structure-Aware Chunking |
| `pnpm demo:search` | Comparativa Vector vs. Léxico vs. Hybrid RRF vs. LLM Reranker |
| `pnpm ask` | RAG CLI end-to-end (`--role=auditor --stream --rerank "..."`) |
| `pnpm demo:security` | Suite adversaria Red-Team vs. Blue-Team (5/5 OWASP LLM) |
| `pnpm eval:retrieval` | Evaluación determinista de retrieval (<1 s: Recall@4, MRR, ACL) |
| `pnpm eval` | Evaluación completa con LLM-as-a-Judge + 6 Quality Gates |
| `pnpm demo:agent` | Demo Agentic RAG (histórico `v1.0` vs. `v2.0` + Gap Analysis) |

---

## Manual de Estudio Incluido (`docs/`)

Este repositorio incluye una guía técnica progresiva en español redactada módulo a módulo:
1. [Plan de Estudio y Presupuesto de Memoria](docs/00-plan-de-estudio.md)
2. [Módulo 1 — Fundamentos de RAG y por qué GRC rompe el Naive RAG](docs/01-fundamentos-rag-y-grc.md)
3. [Módulo 2 — Parsing, Structure-Aware Chunking y Metadata Enrichment](docs/02-chunking-y-metadatos.md)
4. [Módulo 3 — Embeddings, PostgreSQL + `pgvector` e Indexación Híbrida](docs/03-embeddings-y-pgvector.md)
5. [Módulo 4 — Hybrid Search, Reciprocal Rank Fusion (RRF) y Reranking](docs/04-hybrid-search-y-reranking.md)
6. [Módulo 5 — Generation, Grounding, Structured Outputs y Citas Verificables](docs/05-generacion-y-citas.md)
7. [Módulo 6 — Seguridad en RAG (OWASP Top 10 for LLMs & Privacy by Design)](docs/06-seguridad-y-owasp-llm.md)
8. [Módulo 7 — Evaluaciones Automatizadas (Evals) y Observabilidad](docs/07-evals-y-observabilidad.md)
9. [Módulo 8A — Agentic RAG: Tool Calling Seguro y Cross-Framework Mapping](docs/08-agentic-rag.md)
10. [Módulo 8B — Interfaz Web BFF en Next.js 15 App Router + Tailwind CSS](docs/08b-interfaz-web.md)
