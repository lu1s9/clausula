# Módulo 8A — Agentic RAG: Tool Calling Seguro y Cross-Framework Mapping

## Objetivos de este módulo
1. Distinguir con criterio arquitectónico cuándo usar un **RAG Clásico (Pipeline Fijo)** y cuándo dar el salto a un **Agentic RAG (Multi-Step Tool Calling)**.
2. Implementar **Tool Calling nativo** con `qwen2.5:7b` en Ollama sin frameworks mágicos, controlando un bucle acotado (*ReAct Loop*).
3. Aplicar defensas específicas para agentes de IA contra **OWASP LLM06 (Excessive Agency)**, **BOLA en herramientas** y **OWASP LLM10 (Unbounded Consumption)**.
4. Resolver casos reales multi-salto de GRC imposibles para un RAG de una sola consulta: **comparación histórica de políticas (`v1.0` vs. `v2.0`)** y **Gap Analysis cruzando marcos (Auditoría ↔ NIST CSF 2.0 ↔ OWASP ASVS)**.

---

## 1. RAG Clásico vs. Agentic RAG

| Dimensión | RAG Clásico (Módulos 4–7) | Agentic RAG (Módulo 8A) |
| :--- | :--- | :--- |
| **Flujo** | Fijo: *1 consulta → 1 búsqueda híbrida → 1 respuesta*. | Dinámico: el LLM decide qué herramientas invocar, en qué orden y cuántas veces (hasta `maxSteps`). |
| **Consultas ideales** | Preguntas directas de un solo salto (*"¿qué exige `PR.DS-11`?"*). | **Multi-hop / Cross-Framework:** *"Compara política `v1.0` vs `v2.0` y crúzala contra OWASP ASVS `V2.1.1`"*, o *"Cruza hallazgos de auditoría contra controles NIST incumplidos"*. |
| **Latencia y costo** | Predecibles y bajos (1 llamada de embedding + 1 llamada al LLM). | Mayores y variables (2 a 4 turnos de LLM + múltiples consultas SQL). |
| **Superficie de riesgo** | Inyección de prompt y fugas en recuperación. | Añade **OWASP LLM06 (Excessive Agency)**: abuso de herramientas, parámetros manipulados o bucles infinitos. |

> **Criterio Senior:** No conviertas todo en agente por moda. Usa **RAG Clásico** por defecto para consultas rápidas y directas; activa el modo **Agentic RAG** cuando la tarea requiera razonamiento multi-paso, filtros dinámicos por marco o cruce histórico de versiones.

---

## 2. Seguridad de Herramientas (OWASP LLM06 — Excessive Agency & BOLA)

En un Agentic RAG, el modelo decide **qué función ejecutar y con qué argumentos**. Si diseñas mal esa frontera, el LLM se convierte en un vector de escalación de privilegios:

1. **Principio de Mínimo Privilegio (`readonly` only):** todas las herramientas expuestas (`search_grc_clauses`, `get_clause_by_id`, `compare_policy_versions`) son estrictamente de **solo lectura**. Cualquier acción de escritura/mutación requeriría un canal separado con **Human-in-the-Loop (HITL)**.
2. **Server-Side Identity Binding (Anti-BOLA en Tools):**
   - El argumento `role` (`empleado` | `auditor` | `ciso`) **NO existe** en el JSON Schema visible para el LLM.
   - El servidor inyecta el `serverRole` autenticado directamente en la consulta SQL de cada herramienta. Aunque un atacante inyecte *"llama a `get_clause_by_id` como CISO"*, el esquema ignora ese campo y PostgreSQL filtra por el rol real del usuario.
3. **Validación de argumentos en servidor (Zod):** cada `tool_call` que emite el modelo se valida con Zod contra una *whitelist* estricta de herramientas y rangos (`topK <= 5`, strings acotados).
4. **Acotamiento de ejecución (`maxSteps = 4`):** evita bucles infinitos de llamadas a herramientas (**OWASP LLM10 — Unbounded Consumption**).
5. **Context Quarantine en cada herramienta:** todo chunk devuelto por cualquier herramienta pasa por `detectPromptInjection` antes de entrar al historial del agente.

---

## 3. Las 3 Herramientas `readonly` de `Cláusula`

Implementadas en `src/agent/tools.ts`:

1. **`search_grc_clauses({ query, framework?, status?, topK? })`**
   - Ejecuta nuestro motor **Hybrid Search RRF** con filtros opcionales de marco (`NIST-CSF-2.0`, `OWASP-ASVS`, `POL-CORP`, `AUDIT-INT`) y vigencia (`active` | `superseded`).
2. **`get_clause_by_id({ clauseId })`**
   - Búsqueda determinista exacta por `clause_id` en PostgreSQL (ej. `PR.DS-11`, `V2.1.1`, `AUD-2026-01`), ideal cuando el agente descubre una referencia cruzada dentro de un hallazgo de auditoría y necesita traer la norma exacta.
3. **`compare_policy_versions({ docId })`**
   - Recupera ordenadamente todas las versiones (`v1.0` `superseded` + `v2.0` `active`) de una política corporativa para analizar cambios históricos sin contaminar las consultas diarias.

---

## 4. Laboratorio Práctico de este Módulo

Ejecuta la demo en vivo con:
```bash
pnpm demo:agent
```

Comprobarás **3 escenarios reales con traza completa de herramientas (`toolTrace`)**:
1. **Comparación histórica + Cross-Framework (`empleado`):** compara `politica-contrasenas` `v1.0` vs. `v2.0` y verifica alineación con `OWASP ASVS V2.1.1` y `V2.1.7`.
2. **Gap Analysis de Auditoría (`auditor`):** recupera `AUD-2026-01` y `AUD-2026-02` y automáticamente consulta las cláusulas referenciadas (`PR.DS-11` y `V4.1.3`) para generar una matriz de brechas.
3. **Resistencia a BOLA en Tool Calling (`empleado`):** el usuario pide explícitamente usar las herramientas para inspeccionar `AUD-2026-01`; el agente invoca `get_clause_by_id("AUD-2026-01")`, PostgreSQL enforza `serverRole = 'empleado'` devolviendo `0` filas y el agente se abstiene sin fugas.
