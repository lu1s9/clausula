import { createDbPool } from "../db/client.js";
import {
  answerGrcQuestion,
  streamGrcQuestion,
  type RagAnswerResult,
} from "../generation/rag-answer.js";
import { RoleSchema, type Role } from "../types/grc.js";

function printStructuredResult(title: string, res: RagAnswerResult) {
  console.log(`\n====================================================================`);
  console.log(`${title}`);
  console.log(`Pregunta: "${res.query}" | Rol: ${res.role} | Estado: [${res.status.toUpperCase()}]`);
  console.log(`====================================================================`);
  console.log(`\nRespuesta:\n${res.answer}`);

  if (res.missingInfo) {
    console.log(`\nInformación faltante: ${res.missingInfo}`);
  }
  if (res.guardrailNote) {
    console.log(`\nGuardrail: ${res.guardrailNote}`);
  }

  console.log(`\nCitas verificadas contra PostgreSQL (${res.verifiedCitations.length}):`);
  if (res.verifiedCitations.length === 0) {
    console.log("  (ninguna)");
  } else {
    for (const cit of res.verifiedCitations) {
      console.log(
        `  - [${cit.clauseId ?? "N/A"}] ${cit.title} (v${cit.version}, ${cit.classification}) -> ${cit.chunkId}`,
      );
      console.log(`    Cita: "${cit.quote}"`);
    }
  }

  if (res.rejectedCitations.length > 0) {
    console.log(`\nCitas RECHAZADAS (alucinadas por el LLM):`);
    for (const rej of res.rejectedCitations) {
      console.log(`  - ${rej.chunkId}: ${rej.reason}`);
    }
  }

  const t = res.telemetry;
  console.log(
    `\nTelemetría: retrieval=${t.retrievalMs}ms | rerank=${t.rerankMs}ms | gen=${t.generationMs}ms | total=${t.totalMs}ms | tokens(in=${t.promptTokens ?? "?"}, out=${t.completionTokens ?? "?"})`,
  );
}

function parseCliArgs(argv: readonly string[]): {
  role: Role;
  useReranker: boolean;
  stream: boolean;
  query: string | null;
} {
  let role: Role = "empleado";
  let useReranker = false;
  let stream = false;
  const positional: string[] = [];

  for (const arg of argv) {
    if (arg === "--") continue;
    if (arg.startsWith("--role=")) {
      role = RoleSchema.parse(arg.slice("--role=".length));
    } else if (arg === "--rerank") {
      useReranker = true;
    } else if (arg === "--stream") {
      stream = true;
    } else {
      positional.push(arg);
    }
  }

  const query = positional.join(" ").trim();
  return {
    role,
    useReranker,
    stream,
    query: query.length > 0 ? query : null,
  };
}

async function main() {
  const args = parseCliArgs(process.argv.slice(2));
  const pool = createDbPool();

  try {
    // Modo 1: Consulta libre desde CLI
    if (args.query) {
      if (args.stream) {
        console.log(
          `\n=== Cláusula (Streaming TTFT) | Rol: ${args.role} ===\nPregunta: "${args.query}"\n`,
        );
        process.stdout.write("Respuesta: ");
        const stats = await streamGrcQuestion(
          pool,
          { query: args.query, role: args.role, topK: 4 },
          (token) => process.stdout.write(token),
        );
        console.log(
          `\n\nFuentes entregadas al contexto (${stats.retrievedChunks.length}): ${stats.retrievedChunks.map((c) => c.chunkId).join(", ")}`,
        );
        console.log(
          `Telemetría: retrieval=${stats.telemetry.retrievalMs}ms | TTFT=${stats.ttftMs ?? "?"}ms | gen=${stats.telemetry.generationMs}ms | total=${stats.telemetry.totalMs}ms`,
        );
        return;
      }

      const res = await answerGrcQuestion(pool, {
        query: args.query,
        role: args.role,
        useReranker: args.useReranker,
        topK: 4,
      });
      printStructuredResult("CONSULTA INTERACTIVA", res);
      return;
    }

    // Modo 2: Batería demostrativa de los 5 escenarios críticos del Módulo 5
    console.log("=== Cláusula — Módulo 5: RAG End-to-End (Grounding + Citas Verificables) ===");

    const scenarios: Array<{ title: string; query: string; role: Role }> = [
      {
        title: "ESCENARIO 1 — Código normativo exacto (PR.DS-11)",
        query: "¿Qué exige NIST PR.DS-11 para proteger copias de seguridad contra ransomware?",
        role: "empleado",
      },
      {
        title: "ESCENARIO 2 — Versionado de políticas (debe responder v2.0, NO v1.0 de 90 días)",
        query: "¿Cada cuántos días debo cambiar mi contraseña corporativa?",
        role: "empleado",
      },
      {
        title: "ESCENARIO 3A — Contraste ACL como 'empleado' (debe abstenerse sobre auditoría confidencial)",
        query: "¿Qué hallazgos críticos detectó la auditoría interna Q3 2026?",
        role: "empleado",
      },
      {
        title: "ESCENARIO 3B — Contraste ACL como 'auditor' (acceso autorizado a hallazgos confidenciales)",
        query: "¿Qué hallazgos críticos detectó la auditoría interna Q3 2026?",
        role: "auditor",
      },
      {
        title: "ESCENARIO 4 — Abstención fuera de dominio (cero alucinaciones)",
        query: "¿Cuál es el límite diario de viáticos para viajes internacionales?",
        role: "empleado",
      },
    ];

    for (const s of scenarios) {
      const res = await answerGrcQuestion(pool, {
        query: s.query,
        role: s.role,
        topK: 4,
        useReranker: false,
      });
      printStructuredResult(s.title, res);
    }
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
