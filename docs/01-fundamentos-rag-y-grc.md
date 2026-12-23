# Módulo 1 — Fundamentos de RAG y por qué GRC rompe el "Naive RAG"

## Objetivos de este módulo
1. Entender con precisión qué es **Retrieval-Augmented Generation (RAG)** y cuándo elegirlo frente a **Fine-Tuning** o **Long Context**.
2. Comprender cómo funcionan los **Embeddings** y la **Cosine Similarity** (similitud del coseno) sin caja negra.
3. Dominar la arquitectura de dos pipelines: **Offline (Ingestion)** y **Online (Query)**.
4. Identificar por qué un **Naive RAG** (solo vectores + chunking ciego) falla en **GRC (Governance, Risk, and Compliance)** y qué controles arquitectónicos necesitamos desde el día 1.

---

## 1. El problema fundamental: Memoria Paramétrica vs. Conocimiento No Paramétrico

Un **Large Language Model (LLM)** tiene dos limitaciones estructurales cuando se usa en un entorno corporativo o regulatorio:

1. **Knowledge Cutoff (fecha de corte):** su conocimiento interno (*Parametric Memory*, codificado en los pesos de la red neuronal durante el entrenamiento) está congelado en el pasado y **no conoce tus políticas internas, auditorías ni reformas recientes**.
2. **Hallucinations (alucinaciones):** el modelo es un predictor probabilístico de tokens, no una base de datos factual. Si no recuerda el contenido exacto del artículo 16 de la LGPDPPSO o de la cláusula A.8.24 de ISO/IEC 27001:2022, puede redactar una respuesta que *suena* jurídicamente impecable pero es falsa.

**RAG (Retrieval-Augmented Generation)** resuelve esto separando el **razonamiento lingüístico** (el LLM) de la **fuente de verdad** (*Non-Parametric Knowledge*, tu base de datos documental): antes de pedirle al modelo que responda, recuperas los fragmentos exactos y verificados relevantes para la pregunta y se los inyectas en su **Context Window** (*Grounding*).

### Matriz de decisión: RAG vs. Fine-Tuning vs. Long Context

| Enfoque | Qué hace | Ideal para... | Por qué NO basta por sí solo en GRC |
| :--- | :--- | :--- | :--- |
| **RAG** | Busca fragmentos relevantes en tiempo de consulta y los inyecta en el prompt. | Conocimiento cambiante, privado, auditable y con citas verificables. | Requiere diseñar bien ingesta, búsqueda, permisos y evaluación. |
| **Fine-Tuning** | Ajusta los pesos del modelo entrenándolo con ejemplos nuevos. | Cambiar el *estilo*, formato, jerga o comportamiento del modelo. | **Mal mecanismo para hechos dinámicos:** no puedes reentrenar cada vez que cambia una política, no da citas deterministas y no respeta permisos por usuario (ACL). |
| **Long Context** | Meter documentos completos directamente en el prompt (ej. 128k–1M tokens). | Analizar 1–3 documentos específicos completos (ej. revisar un contrato). | Costoso en memoria/latencia (*KV cache* en local crece rápido), sufre degradación de atención en textos largos (*Lost in the Middle*) y no escala a cientos de normas/políticas. |

> **Regla arquitectónica:** Usa **Fine-Tuning** para *cómo* habla el modelo; usa **RAG** para *qué* sabe el modelo y *con qué evidencia* responde.

---

## 2. Embeddings y Similitud Semántica (sin magia)

¿Cómo encuentra una computadora un párrafo que responde a *"¿cómo evitar que un atacante borre mis copias de seguridad?"* cuando la política oficial dice *"se implementará almacenamiento inmutable WORM (Object Lock) para mitigar el impacto de ransomware"* y **no comparten casi ninguna palabra exacta**?

### 2.1 ¿Qué es un Embedding?
Un **Embedding Model** es una red neuronal especializada que transforma un texto en un **vector denso** (*Dense Vector*): un arreglo fijo de números decimales (por ejemplo, `768` o `1024` dimensiones):

```text
"almacenamiento inmutable contra ransomware" ──► [ 0.041, -0.182, 0.774, ..., -0.029 ] (1024 dims)
"proteger backups de borrado malicioso"      ──► [ 0.038, -0.175, 0.761, ..., -0.033 ] (1024 dims)
"política de vacaciones del personal"        ──► [-0.612,  0.404, 0.019, ...,  0.511 ] (1024 dims)
```

En ese espacio geométrico multidimensional, los textos con **significado similar** apuntan en direcciones cercanas, aunque usen sinónimos o incluso idiomas distintos (clave en modelos multilingües como `bge-m3`, donde una pregunta en español puede acercarse a una norma en inglés como NIST CSF 2.0).

### 2.2 Cosine Similarity (Similitud del Coseno)
Para medir qué tan cercanos son el vector de la pregunta ($\vec{q}$) y el vector de cada fragmento almacenado ($\vec{d}$), medimos el coseno del ángulo entre ambos:

$$\text{Cosine Similarity}(\vec{q}, \vec{d}) = \frac{\vec{q} \cdot \vec{d}}{\|\vec{q}\| \, \|\vec{d}\|}$$

- **`1.0`**: misma dirección (significado casi idéntico).
- **`0.0`**: ortogonales (sin relación semántica).
- **`-1.0`**: direcciones opuestas.

En PostgreSQL con `pgvector`, el operador `<=>` calcula la **Cosine Distance** ($1 - \text{Cosine Similarity}$), por lo que **menor distancia = mayor similitud**.

---

## 3. Anatomía de un Sistema RAG: Los Dos Pipelines

Todo sistema RAG real se divide en dos flujos desacoplados:

```mermaid
flowchart LR
    subgraph OFFLINE["1. Pipeline Offline (Ingesta / Indexing)"]
        A["Documentos GRC<br/>(MD / PDF / Políticas)"] --> B["Parsing &<br/>Structure-Aware Chunking"]
        B --> C["Metadata Enrichment<br/>(norma, cláusula, ACL)"]
        C --> D["Embedding Model<br/>(Ollama: bge-m3)"]
        D --> E[("PostgreSQL<br/>pgvector + Full-Text")]
    end

    subgraph ONLINE["2. Pipeline Online (Consulta / Query)"]
        Q["Pregunta + Rol de Usuario"] --> F["ACL Pre-Filtering<br/>(SQL WHERE)"]
        F --> G["Hybrid Search<br/>(Vector + BM25/FTS)"]
        G --> H["Fusion (RRF) +<br/>Reranking"]
        H --> I["Prompt Grounded +<br/>LLM (Ollama: qwen2.5:7b)"]
        I --> J["Structured Output (Zod)<br/>Respuesta + Citas"]
    end

    E -.-> F
```

1. **Pipeline Offline (Ingesta):** corre cuando cargas o actualizas documentos. Aquí defines la calidad del conocimiento (chunking, metadatos, embeddings, índices).
2. **Pipeline Online (Consulta):** corre en cada pregunta del usuario. Aquí controlas **latencia**, **permisos de acceso**, **precisión de recuperación** y **fidelidad de la respuesta**.

---

## 4. Por qué GRC rompe un "Naive RAG"

Un **Naive RAG** (el clásico tutorial de 30 líneas: dividir texto cada 500 caracteres → sacar embeddings → buscar Top-5 por coseno → pegar al LLM) falla sistemáticamente en GRC por 5 motivos:

| Fallo del Naive RAG | Ejemplo real en GRC | Solución de ingeniería en `Cláusula` |
| :--- | :--- | :--- |
| **1. Ceguera a códigos exactos** | Buscar *"NIST PR.DS-10"* o *"ASVS V2.1.1"* puede devolver controles parecidos pero con otro código porque los embeddings diluyen códigos alfanuméricos. | **Hybrid Search** (Vector + Full-Text/BM25) + **RRF** (Módulo 4). |
| **2. Chunks rotos** | Cortar un artículo de la LFPDPPP justo antes del párrafo *"Salvo en los casos de excepción..."* invierte su significado legal. | **Structure-Aware Chunking** por secciones/cláusulas + metadatos jerárquicos (Módulo 2). |
| **3. Mezcla de versiones o marcos** | Mezclar requisitos de ISO 27001:2013 con ISO 27001:2022, o LFPDPPP (privado) con LGPDPPSO (público). | **Metadata Filtering** obligatorio (`framework`, `version`, `effective_date`). |
| **4. Fuga de datos por permisos (BOLA)** | Recuperar un informe confidencial y pedirle al LLM en el prompt que "no lo muestre". Un *Prompt Injection* o fuga indirecta expone la información. | **Document-Level ACL Pre-Filtering** en la cláusula SQL `WHERE` antes de rankear (Módulo 6). |
| **5. Alucinación convincente** | El usuario pregunta por una política que no existe en el corpus y el LLM responde con su memoria paramétrica genérica. | **Grounding estricto + Abstención + Citas verificables + Evals** (Módulos 5 y 7). |

---

## 5. Micro-lección de Seguridad desde el Día 1

- **[Sec / BOLA & OWASP LLM02 — Sensitive Information Disclosure]:** Un LLM **no es una frontera de autorización determinista**. Si un documento confidencial entra en la *Context Window*, ya cruzaste el límite de confianza (*Trust Boundary*). Además, si aplicas *post-filtering* después de traer el Top-5, puedes sufrir **Post-Filtering Starvation**: los 5 chunks eran confidenciales, se descartan y el usuario se queda sin respuesta aunque sí existiera información pública en el puesto #6. Por eso, **los permisos (ACL/RBAC) se filtran siempre en SQL antes del ranking (Pre-Filtering)**.
- **[GRC / Privacy by Design — LFPDPPP / LGPDPPSO / GDPR]:** Ejecutar embeddings y LLM localmente con **Ollama** elimina transferencias internacionales de datos a terceros durante desarrollo y auditoría interna, minimizando superficie de cumplimiento.

---

## 6. Preparación del Entorno Local (Checklist Práctico)

Antes de pasar al **Módulo 2**, deja listo el entorno en tu MacBook Air M4 (16 GB):

1. **Instalar Ollama** (si usas Homebrew o desde [ollama.com](https://ollama.com)):
   ```bash
   brew install ollama
   ```
2. **Iniciar el servicio de Ollama** (o abrir la app de Ollama si la instalas desde la web):
   ```bash
   ollama serve
   ```
3. **Descargar los 2 modelos del proyecto** (en otra terminal):
   ```bash
   ollama pull bge-m3
   ollama pull qwen2.5:7b
   ```
4. **Verificar que Docker esté corriendo** (lo usaremos en el Módulo 3 para PostgreSQL + `pgvector`):
   ```bash
   docker info --format '{{.ServerVersion}}'
   ```

---

## 7. Checkpoint de Comprensión (antes del Módulo 2)

Reflexiona brevemente antes de pasar a código:

1. Si mañana actualizamos la *Política de Respuesta a Incidentes* de versión `v1.0` a `v2.0`, ¿qué tendría que hacer nuestro **Pipeline Offline** con los chunks viejos en PostgreSQL para evitar contradicciones en las respuestas?
2. ¿Por qué necesitamos almacenar los embeddings con el **mismo modelo** tanto en ingesta (Offline) como en consulta (Online)? ¿Qué pasaría si indexas con `bge-m3` y luego buscas con `nomic-embed-text`?
