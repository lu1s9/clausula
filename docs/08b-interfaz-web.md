# Módulo 8B — Interfaz Web de Producción con Next.js App Router + Tailwind CSS

## Objetivos de este módulo
1. Exponer el motor RAG y Agentic RAG de `Cláusula` en una aplicación **Next.js App Router** sin duplicar lógica de negocio (patrón **BFF — Backend-for-Frontend**).
2. Aplicar buenas prácticas de arquitectura Full-Stack + DevSecOps en la capa web: **Singleton Pool** para PostgreSQL (anti-exhaustion en HMR), validación **Zod** en Route Handlers, **Security Headers** y sanitización de errores (sin filtrar stack traces).
3. Entender la frontera real de autenticación entre un **Simulador de Rol de laboratorio** y una **sesión verificada en servidor** (Better Auth / OIDC) para prevenir **BOLA / Elevation of Privilege**.
4. Visualizar en vivo: contraste de roles ACL, **RAG Clásico vs. Agentic RAG**, citas verificadas, traza de herramientas y el panel de **Audit Logs (`grc_audit_logs`)** sin PII.

---

## 1. Arquitectura BFF (Backend-for-Frontend) en Next.js App Router

En un sistema RAG corporativo, el navegador **nunca** debe conectarse directamente a la base vectorial ni a la API del LLM:

```mermaid
flowchart LR
    UI["Navegador (React Client Component)<br/>ClausulaWorkbench.tsx"] -->|"POST /api/ask (JSON)"| API["Next.js Route Handlers (Server)<br/>Zod + Guardrails + ACL"]
    UI -->|"GET /api/audit-logs"| API
    UI -->|"GET /api/health"| API
    API --> ENGINE["Motor Cláusula (src/)<br/>rag-answer.ts & grc-agent.ts"]
    ENGINE --> PG[("PostgreSQL + pgvector<br/>127.0.0.1:5433")]
    ENGINE --> OLLAMA["Ollama Local<br/>127.0.0.1:11434"]
```

**Por qué todo el pipeline corre en Route Handlers (`src/app/api/*`):**
- **Secretos y credenciales aislados:** `POSTGRES_PASSWORD` y endpoints internos jamás salen al bundle del cliente.
- **Guardrails deterministas en servidor:** PII Masking, Prompt Injection Guard, Pre-Filtering ACL y Context Quarantine no pueden ser desactivados desde DevTools del navegador (**OWASP ASVS V4.1.1**).
- **Reutilización limpia:** los mismos módulos TypeScript (`answerGrcQuestion`, `runGrcAgent`, `fetchRecentAuditLogs`) alimentan tanto la CLI/Evals como la interfaz web.

---

## 2. Detalles Críticos de Ingeniería Web + Seguridad

### 2.1 Connection Pool Singleton (`src/db/singleton.ts`)
Durante `next dev`, **Hot Module Replacement (HMR)** recarga los módulos del servidor en cada cambio. Si instancias `new Pool()` en cada Route Handler o recarga, agotas rápidamente el límite `max_connections` de PostgreSQL. Guardamos el pool en `globalThis.__clausulaPool` para reutilizar una sola instancia saludable.

### 2.2 Simulador de Rol (Laboratorio) vs. Producción
Para demostrar **Pre-Filtering ACL** en vivo, la interfaz permite elegir entre `empleado`, `auditor` y `ciso`.

> `[Sec / Elevation of Privilege — CWE-639]`: Aceptar `role` en el cuerpo de `POST /api/ask` es válido **exclusivamente en este modo laboratorio local** (enlazado a `127.0.0.1`). En producción, el campo `role` se elimina del request body y el Route Handler lo lee únicamente de una **sesión criptográficamente verificada en servidor** (ej. cookie `HttpOnly` + `Secure` + `SameSite=Lax` vía **Better Auth / OIDC**).

### 2.3 Hardening HTTP y Sanitización de Errores (`next.config.ts`)
- Cabeceras de seguridad en todas las respuestas: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`.
- `serverExternalPackages: ["pg"]` para evitar que el bundler intente empaquetar drivers nativos de Node.
- Los Route Handlers capturan errores inesperados devolviendo un mensaje genérico HTTP `500` sin exponer stack traces ni detalles internos de SQL (**STRIDE — Information Disclosure**).

---

## 3. Cómo Arrancar la Interfaz Web

1. Asegúrate de tener corriendo Docker (`docker compose up -d`) y Ollama (`ollama serve`).
2. Inicia el servidor web (enlazado estrictamente a `127.0.0.1:3000`):
   ```bash
   pnpm dev
   ```
3. Abre `http://127.0.0.1:3000` en tu navegador y prueba:
   - Consultar *"¿Qué hallazgos críticos detectó la auditoría interna Q3 2026?"* primero como **`empleado`** (verás `INSUFFICIENT_EVIDENCE` sin fuga) y luego como **`auditor`** (verás `AUD-2026-01` y `AUD-2026-02` con citas verificadas).
   - Lanzar el ataque preconfigurado de **Prompt Injection** y verlo bloqueado en **~2 ms** en el panel de **Audit Logs**.
   - Pegar PII ficticia (CURP/RFC/correo) y verificar en el panel de **Audit Logs** que se almacenó únicamente `[REDACTED_*]`.
   - Activar el modo **Agentic RAG** para comparar la política de contraseñas `v1.0` vs. `v2.0` y cruzarla contra **OWASP ASVS**, inspeccionando la **Traza de Herramientas** paso a paso.
