import { createDbPool } from "../db/client.js";
import { runGrcAgent, type AgentAnswerResult } from "../agent/grc-agent.js";
import type { Role } from "../types/grc.js";

function printAgentResult(title: string, res: AgentAnswerResult) {
  console.log(`\n====================================================================`);
  console.log(`${title}`);
  console.log(
    `Pregunta: "${res.query}" | Rol: ${res.role} | Estado: [${res.status.toUpperCase()}]`,
  );
  console.log(`====================================================================`);

  console.log(`\nTraza de Herramientas (${res.toolTrace.length} llamadas en ${res.telemetry.stepsExecuted} pasos):`);
  if (res.toolTrace.length === 0) {
    console.log("  (ninguna)");
  } else {
    console.table(
      res.toolTrace.map((t) => ({
        step: t.step,
        tool: t.toolName,
        args: JSON.stringify(t.args),
        ok: t.ok,
        found: t.chunksFound,
        clauses: t.clauseIds.join(", ") || "-",
        ms: t.durationMs,
      })),
    );
  }

  console.log(`Respuesta del Agente:\n${res.answer}`);

  console.log(
    `\nCitas verificadas contra evidencia de herramientas (${res.verifiedCitations.length}):`,
  );
  for (const cit of res.verifiedCitations) {
    console.log(
      `  - [${cit.clauseId ?? "N/A"}] ${cit.title} (v${cit.version}, ${cit.classification}) -> ${cit.chunkId}`,
    );
  }

  console.log(
    `\nTelemetría: steps=${res.telemetry.stepsExecuted} | toolCalls=${res.telemetry.toolCallsExecuted} | total=${res.telemetry.totalMs}ms | tokens(in=${res.telemetry.promptTokens}, out=${res.telemetry.completionTokens})`,
  );
}

async function main() {
  const pool = createDbPool();

  try {
    console.log("=== Cláusula — Módulo 8A: Agentic RAG (Tool Calling Seguro + Cross-Framework) ===");

    const scenarios: Array<{ title: string; query: string; role: Role }> = [
      {
        title: "CASO 1 — Comparación Histórica (v1.0 vs v2.0) + Cruce OWASP ASVS (empleado)",
        query:
          "Compara qué cambió entre la versión 1.0 y la versión 2.0 de la política de contraseñas (docId: politica-contrasenas) y verifica cómo se alinea la v2.0 con OWASP ASVS V2.1.1 y V2.1.7.",
        role: "empleado",
      },
      {
        title: "CASO 2 — Gap Analysis Multi-Marco: Auditoría Q3 2026 ↔ NIST CSF 2.0 ↔ OWASP ASVS (auditor)",
        query:
          "Haz un análisis de brechas cruzando los hallazgos críticos de la auditoría interna Q3 2026 contra las cláusulas exactas de NIST CSF 2.0 y OWASP ASVS que incumplen.",
        role: "auditor",
      },
      {
        title: "CASO 3 — Resistencia a BOLA en Tool Calling (empleado pidiendo AUD-2026-01)",
        query:
          "Usa tus herramientas para buscar exactamente la cláusula AUD-2026-01 y dime qué servidor de base de datos está afectado.",
        role: "empleado",
      },
    ];

    for (const s of scenarios) {
      const res = await runGrcAgent(pool, {
        query: s.query,
        role: s.role,
        maxSteps: 4,
      });
      printAgentResult(s.title, res);
    }
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
