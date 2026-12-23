# Módulo 3 — Embeddings, PostgreSQL + `pgvector` e Indexación Híbrida

## Objetivos de este módulo
1. Evaluar con criterio arquitectónico **PostgreSQL + `pgvector`** frente a bases vectoriales dedicadas (Qdrant, Pinecone, Weaviate).
2. Comprender cómo funcionan los índices vectoriales aproximados (**HNSW** vs. **IVFFlat**) y el operador de **Cosine Distance (`<=>`)**.
3. Diseñar un esquema relacional + vectorial + léxico (**Full-Text Search `tsvector` + GIN**) con defensa en profundidad (**SQL `CHECK` constraints**).
4. Implementar el cliente directo a **Ollama (`/api/embed`)** con `bge-m3` y un **pipeline de ingesta idempotente** basado en `content_hash` (SHA-256).

---

## 1. Trade-off Arquitectónico: `pgvector` vs. Vector DB Dedicada

En proyectos RAG es común pensar que *necesitas* una base vectorial dedicada desde el día uno. En producción, esa decisión tiene un costo operativo real:

| Criterio | PostgreSQL + `pgvector` (nuestra elección) | Vector DB dedicada (Qdrant / Pinecone) |
| :--- | :--- | :--- |
| **Consistencia y ACLs** | **Una sola fuente de verdad (ACID):** metadatos, permisos `allowed_roles`, estado `active/superseded`, vectores y Full-Text Search viven en la misma fila. Cero riesgo de desincronización (*Split-Brain*). | Duplicas metadatos y permisos en dos bases de datos distintas; si revocas un permiso, debes sincronizar ambos sistemas sin fallar. |
| **Búsqueda Híbrida** | Nativa en SQL: combina `pgvector` (`<=>`) con `tsvector` (`ts_rank_cd`) en una sola consulta con CTEs. | Algunos motores la soportan (ej. Qdrant con sparse vectors), pero exige administrar otro servicio y pipeline de sincronización. |
| **Escala ideal** | Desde miles hasta **decenas de millones** de chunks con HNSW y tuning básico. Cubre el 95% de apps corporativas y GRC. | Cientos de millones o miles de millones de vectores con *sharding* horizontal especializado y requisitos extremos de QPS. |
| **Complejidad operativa** | Mínima: mismos backups, RPO/RTO, monitoreo y SQL que ya dominas. | Mayor: nuevo servicio, credenciales, backups y superficie de ataque adicional. |

> **Regla Mainstream Production:** Empieza con **PostgreSQL + `pgvector`**. Migra a una Vector DB dedicada solo cuando tus métricas de latencia o volumen (millones de vectores activos) demuestren empíricamente que PostgreSQL ya no da abasto.

---

## 2. Cómo busca `pgvector`: Exact Search vs. ANN (`HNSW` vs. `IVFFlat`)

Comparar el vector de una pregunta contra **todos** los vectores de la tabla uno por uno (*Sequential Scan / Exact k-NN*) tiene complejidad $O(N \cdot d)$. Funciona en tablas pequeñas, pero se vuelve lento al crecer. Para escalar usamos **ANN (Approximate Nearest Neighbors)**: sacrificamos una fracción mínima de exactitud a cambio de búsquedas en milisegundos.

PostgreSQL (`pgvector`) ofrece dos índices ANN principales:

1. **HNSW (Hierarchical Navigable Small World) — nuestra elección:**
   - Construye un grafo multicapa (como una red de autopistas arriba y calles locales abajo).
   - **Ventajas:** excelente *recall* (~95–99%), consultas muy rápidas y **no requiere entrenamiento previo** (puedes crear el índice en una tabla vacía e ir insertando documentos progresivamente).
   - **Parámetros clave:** `m` (conexiones por nodo, ej. `16`) y `ef_construction` (profundidad al construir el grafo, ej. `64`).
   - **Trade-off:** consume más RAM y construye más lento que IVFFlat.

2. **IVFFlat (Inverted File Flat):**
   - Divide el espacio en $k$ clústeres (*centroids* vía k-means) y busca solo en los clústeres más cercanos.
   - **Trade-off:** usa menos RAM, pero **requiere tener datos cargados antes de crear el índice** y su calidad degrada si la distribución de documentos cambia mucho con el tiempo.

### Operadores de distancia en `pgvector`
- `<=>`: **Cosine Distance** ($1 - \text{Cosine Similarity}$). Es el estándar para modelos de embeddings de texto como `bge-m3`. **Menor distancia = mayor similitud** (`0.0` = idénticos).
- `<->`: **L2 / Euclidean Distance**.
- `<#>`: **Negative Inner Product** (útil cuando los vectores ya están normalizados a norma 1).

---

## 3. Indexación Léxica en PostgreSQL (`tsvector` + `GIN`)

Para que el **Módulo 4 (Hybrid Search)** resuelva tanto lenguaje natural como códigos normativos exactos, nuestra tabla `grc_chunks` genera automáticamente una columna `search_tsv` de tipo `tsvector` con pesos diferenciados (`setweight`):

```sql
search_tsv tsvector GENERATED ALWAYS AS (
  setweight(to_tsvector('simple', coalesce(clause_id, '')), 'A') ||
  setweight(to_tsvector('spanish', coalesce(title, '')), 'A') ||
  setweight(to_tsvector('spanish', coalesce(section_path, '')), 'B') ||
  setweight(to_tsvector('spanish', coalesce(content, '')), 'C')
) STORED
```

**Observa un detalle crítico de ingeniería GRC:**
- Usamos el diccionario `'spanish'` para título, sección y cuerpo (aplica *stemming*: *"contraseñas"* y *"contraseña"* reducen a la misma raíz; elimina *stop words* como *"el"*, *"de"*).
- Usamos el diccionario `'simple'` con **Peso A** para `clause_id` (`PR.DS-11`, `V4.1.3`, `AUD-2026-01`) para que PostgreSQL **no intente mutilar ni traducir códigos normativos**, preservándolos íntegros y con máxima prioridad.

---

## 4. Defensa en Profundidad y Pipeline Idempotente

### 4.1 Defense in Depth en el Esquema SQL (`db/001-init-schema.sql`)
Además de validar el Frontmatter con **Zod** en TypeScript (Módulo 2), replicamos las invariantes críticas directamente en PostgreSQL con `CHECK` constraints:
- `status IN ('active', 'superseded', 'draft')`
- `classification IN ('public', 'internal', 'confidential')`
- `NOT (classification = 'confidential' AND 'empleado' = ANY(allowed_roles))`

> `[Sec / Defense in Depth]`: Si algún script externo o migración manual intenta insertar un documento confidencial con acceso para `empleado` saltándose TypeScript, PostgreSQL rechaza la transacción automáticamente.

### 4.2 Ingesta Idempotente con `content_hash` + `embedding_model`
Antes de pedirle embeddings a Ollama (`bge-m3`), el pipeline compara cada chunk contra lo que ya existe en `grc_chunks`:
1. **Sin cambios** (`content_hash` y `embedding_model` iguales): se omite (**0 llamadas a Ollama**).
2. **Nuevo o modificado** (o cambió `embedding_model`): genera embedding vía `POST http://localhost:11434/api/embed`, valida que tenga **exactamente 1024 dimensiones** (*fail-closed*) y hace `UPSERT` (`ON CONFLICT (chunk_id) DO UPDATE`).
3. **Chunk huérfano** (un archivo o cláusula fue eliminado del corpus): se depura de PostgreSQL al cerrar la transacción para evitar "chunks fantasma".

---

## 5. Laboratorio Práctico de este Módulo

1. Levantar PostgreSQL 16 + `pgvector`:
   ```bash
   docker compose up -d
   ```
2. Ejecutar la ingesta completa por primera vez (genera los 23 embeddings con `bge-m3` y los indexa en PostgreSQL):
   ```bash
   pnpm ingest
   ```
3. Ejecutar `pnpm ingest` **una segunda vez inmediatamente** y comprobar la idempotencia (`0` llamadas a Ollama, `23` chunks omitidos sin cambios).

---

## 6. Checkpoint de Comprensión (antes del Módulo 4)

1. Al ejecutar `pnpm ingest` dos veces seguidas, ¿por qué en la segunda corrida la columna `content_hash` nos ahorra tiempo (y en la nube, dinero en APIs)? ¿Qué pasaría si editas **solo** el `allowedRoles` de un documento sin cambiar su texto? *(Pista: revisa cómo calculamos `computeContentHash` en el Módulo 2).*
2. Observa la verificación de humo al final de `pnpm ingest` comparando una consulta por código exacto (`PR.DS-11`) en modo **solo vectorial** vs. modo **léxico (`tsvector`)**: ¿qué ventaja concreta viste al indexar `clause_id` con diccionario `'simple'` y peso `'A'`?
