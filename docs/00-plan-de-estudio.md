# Cláusula — Plan de Estudio: Sistema RAG de Producción para GRC

Manual práctico y progresivo para diseñar, construir, asegurar y evaluar un sistema de **Retrieval-Augmented Generation (RAG)** aplicado a **GRC (Governance, Risk, and Compliance)**.

> **Principio rector:** Sin frameworks mágicos (*zero LangChain/LlamaIndex* en los módulos base). Construiremos cada engranaje con **TypeScript estricto**, **PostgreSQL (`pgvector` + Full-Text Search)**, **Zod** y llamadas directas a la API local de **Ollama** para entender la arquitectura de fondo.

---

## Stack y Entorno Técnico

| Capa | Elección | Motivo / Trade-off |
| :--- | :--- | :--- |
| **Lenguaje / Runtime** | TypeScript + Node.js (`pnpm`) | Alineado al *Mainstream Production Stack*; facilita evolucionar a una app web/API. |
| **Validación de esquemas** | Zod | Garantiza *Structured Outputs* y validación estricta de contratos en runtime. |
| **Base de datos** | PostgreSQL 16+ con `pgvector` (Docker) | Unifica vectores (**HNSW**), búsqueda léxica (**Full-Text / BM25**) y filtros **ACL/RBAC** en una sola transacción **ACID**. |
| **Embeddings (local)** | Ollama — `bge-m3` (~1.2 GB, 1024 dims) | Excelente rendimiento multilingüe (español + siglas/estándares en inglés) y ventana larga (8,192 tokens). Alternativa ultraligera: `nomic-embed-text` (~274 MB). |
| **LLM Generativo (local)** | Ollama — `qwen2.5:7b` (~4.7 GB, Q4_K_M) | Excelente seguimiento de instrucciones en español, generación JSON estructurado y buena velocidad en Apple Silicon M4 (16 GB RAM). Alternativa: `llama3.1:8b` (~4.9 GB). |
| **Privacidad** | 100% Local (*On-Premise / Localhost*) | *Privacy by Design* y soberanía de datos: cero transferencias a terceros (**LFPDPPP / LGPDPPSO / GDPR**) y costo \$0 durante estudio. |

### Presupuesto de Memoria — MacBook Air M4 (16 GB Unified Memory)

- **macOS + IDE + Docker (PostgreSQL):** ~5–6 GB
- **Ollama (`bge-m3` + `qwen2.5:7b` cargados):** ~6 GB
- **Margen libre operativo:** ~4–5 GB (sin *swap* agresivo)
- **Regla práctica:** mantener modelos generativos en el rango **4B–8B (cuantización Q4_K_M)**. Evitar modelos ≥14B mientras Docker e IDE están activos en paralelo.

---

## Mapa de Módulos

### Fase 0 — Fundamentos Conceptuales
- [x] **[Módulo 1: Fundamentos de RAG y por qué GRC rompe el Naive RAG](./01-fundamentos-rag-y-grc.md)**
  - *Conceptos:* Parametric Memory vs. Non-Parametric Knowledge, RAG vs. Fine-Tuning vs. Long Context, Embeddings, Cosine Similarity, Pipelines Offline vs. Online, Pre-Filtering ACL.

### Fase 1 — Pipeline de Ingesta (*Offline / Indexing*)
- [x] **[Módulo 2: Parsing, Structure-Aware Chunking y Metadata Enrichment](./02-chunking-y-metadatos.md)**
  - *Conceptos:* Fixed-size vs. Recursive vs. Structure-Aware Chunking, Overlap, Tokenization, Metadata Schema para normas GRC.
- [x] **[Módulo 3: Embeddings, Vector Storage e Indexación Híbrida](./03-embeddings-y-pgvector.md)**
  - *Conceptos:* Dimensionalidad, `pgvector` (HNSW vs. IVFFlat), Full-Text Search (`tsvector` / `ts_rank`), diseño relacional + vectorial.

### Fase 2 — Pipeline de Recuperación y Generación (*Online / Query*)
- [x] **[Módulo 4: Hybrid Search, Reciprocal Rank Fusion (RRF) y Reranking](./04-hybrid-search-y-reranking.md)**
  - *Conceptos:* Dense vs. Sparse Retrieval, RRF, Cross-Encoder Reranking, Query Rewriting.
- [x] **[Módulo 5: Generation, Grounding, Structured Outputs y Citas Verificables](./05-generacion-y-citas.md)**
  - *Conceptos:* Defensive System Prompts, Abstention, Verifiable Citations, JSON Schema + Zod, Streaming (TTFT).

### Fase 3 — Seguridad, GRC y Evaluación (*Production Readiness*)
- [x] **[Módulo 6: Seguridad en RAG (OWASP Top 10 for LLMs & Privacy by Design)](./06-seguridad-y-owasp-llm.md)**
  - *Conceptos:* Document-Level ACL / RBAC pre-retrieval (anti-BOLA), Indirect Prompt Injection (LLM01), Sensitive Info Disclosure (LLM02), PII Masking.
- [x] **[Módulo 7: Evaluaciones Automatizadas (Evals) y Observabilidad](./07-evals-y-observabilidad.md)**
  - *Conceptos:* Golden Dataset, Recall@K, MRR, RAG Triad (*Context Relevance, Groundedness, Answer Relevance*), LLM-as-a-Judge, métricas de latencia/tokens.

### Fase 4 — Bonus (Opcional)
- [x] **[Módulo 8A: Agentic RAG — Tool Calling Seguro y Cross-Framework Mapping](./08-agentic-rag.md)**
  - *Conceptos:* ReAct / Tool Calling (`readonly`), Server-Side Identity Binding (OWASP LLM06), Multi-Step Retrieval, Cross-Framework Mapping y comparación histórica de políticas.
- [x] **[Módulo 8B: Interfaz Web Interactiva de `Cláusula` (Next.js App Router + Tailwind)](./08b-interfaz-web.md)**
  - *Conceptos:* BFF en Next.js App Router, Singleton Pool, Security Headers, selector de rol (ACL en vivo), modo Clásico vs. Agentic RAG, citas verificables y panel de observabilidad/Audit Logs.
