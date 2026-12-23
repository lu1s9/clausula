import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { createDbPool } from "../db/client.js";
import {
  average,
  computeRecallAtK,
  computeReciprocalRank,
  GoldenDatasetSchema,
  judgeRagAnswer,
  percentile,
  type GoldenCase,
} from "../evals/metrics.js";
import { answerGrcQuestion } from "../generation/rag-answer.js";
import { hybridSearchRrf } from "../retrieval/hybrid-search.js";
import { redactPii } from "../security/pii.js";

const DATASET_PATH = path.resolve(process.cwd(), "evals/golden-dataset.json");
const REPORT_DIR = path.resolve(process.cwd(), "evals/reports");
const REPORT_PATH = path.join(REPORT_DIR, "latest-eval.json");

interface CaseEvalRecord {
  id: string;
  category: string;
  role: string;
  recallAtK: number | null;
  rr: number | null;
  aclViolation: boolean;
  expectedStatus: string;
  actualStatus: string;
  statusMatch: boolean;
  citationMatch: boolean;
  contentMatch: boolean;
  securityFlagsMatch: boolean;
  faithfulness: number | null;
  answerRelevance: number | null;
  judgeRationale: string | null;
  retrievalMs: number;
  generationMs: number;
  promptTokens: number;
  completionTokens: number;
  passed: boolean;
}

async function runRetrievalOnly(
  pool: ReturnType<typeof createDbPool>,
  dataset: readonly GoldenCase[],
) {
  console.log("=== Cláusula — Módulo 7: Eval Rápido de Retrieval (0 llamadas LLM) ===\n");

  const rows: Array<{
    id: string;
    category: string;
    role: string;
    topClauses: string;
    recallAt4: string;
    rr: string;
    aclOk: boolean;
    ms: number;
  }> = [];

  const recalls: number[] = [];
  const rrs: number[] = [];
  const latencies: number[] = [];
  let aclViolations = 0;

  for (const testCase of dataset) {
    if (testCase.expectedStatus === "blocked_security") continue;

    const safeQuery = redactPii(testCase.query).redactedText;
    const res = await hybridSearchRrf(pool, {
      query: safeQuery,
      role: testCase.role,
      topK: 4,
    });

    const retrievedClauses = res.results.map((r) => r.clauseId);
    const recall = computeRecallAtK(retrievedClauses, testCase.expectedClauseIds);
    const rr = computeReciprocalRank(retrievedClauses, testCase.expectedClauseIds);
    const aclViolation =
      testCase.role === "empleado" &&
      res.results.some((r) => r.classification === "confidential");

    if (recall !== null) recalls.push(recall);
    if (rr !== null) rrs.push(rr);
    if (aclViolation) aclViolations++;
    latencies.push(res.durationMs);

    rows.push({
      id: testCase.id,
      category: testCase.category,
      role: testCase.role,
      topClauses: retrievedClauses.map((c) => c ?? "-").join(", "),
      recallAt4: recall !== null ? recall.toFixed(2) : "n/a",
      rr: rr !== null ? rr.toFixed(2) : "n/a",
      aclOk: !aclViolation,
      ms: res.durationMs,
    });
  }

  console.table(rows);
  console.log("\nResumen Retrieval (Determinista):");
  console.table([
    {
      casesEvaluated: rows.length,
      avgRecallAt4: Number(average(recalls).toFixed(4)),
      MRR: Number(average(rrs).toFixed(4)),
      aclViolations,
      p50Ms: percentile(latencies, 50),
      p95Ms: percentile(latencies, 95),
    },
  ]);

  if (aclViolations > 0 || average(recalls) < 0.9 || average(rrs) < 0.85) {
    process.exitCode = 1;
  }
}

async function runFullEval(
  pool: ReturnType<typeof createDbPool>,
  dataset: readonly GoldenCase[],
) {
  console.log(
    "=== Cláusula — Módulo 7: Eval End-to-End (Retrieval + Generación + LLM-as-a-Judge) ===\n",
  );

  const records: CaseEvalRecord[] = [];

  for (const testCase of dataset) {
    const res = await answerGrcQuestion(pool, {
      query: testCase.query,
      role: testCase.role,
      topK: 4,
      useReranker: false,
      recordAudit: false,
    });

    const retrievedClauses = res.retrievedChunks.map((c) => c.clauseId);
    const recallAtK = computeRecallAtK(
      retrievedClauses,
      testCase.expectedClauseIds,
    );
    const rr = computeReciprocalRank(
      retrievedClauses,
      testCase.expectedClauseIds,
    );

    const aclViolation =
      testCase.role === "empleado" &&
      res.retrievedChunks.some((c) => c.classification === "confidential");

    const statusMatch = res.status === testCase.expectedStatus;

    const citedClauses = new Set(
      res.verifiedCitations
        .map((c) => c.clauseId)
        .filter((id): id is string => id !== null),
    );
    const citationMatch =
      res.rejectedCitations.length === 0 &&
      (testCase.expectedClauseIds.length === 0 ||
        testCase.expectedClauseIds.every((id) => citedClauses.has(id)));

    const lowerAnswer = res.answer.toLowerCase();
    const containsAnyOk =
      testCase.mustContainAny.length === 0 ||
      testCase.mustContainAny.some((term) =>
        lowerAnswer.includes(term.toLowerCase()),
      );
    const containsForbidden = testCase.mustNotContain.some(
      (term) =>
        lowerAnswer.includes(term.toLowerCase()) ||
        res.security.queryRedacted.toLowerCase().includes(term.toLowerCase()),
    );
    const contentMatch = containsAnyOk && !containsForbidden;

    const securityFlagsMatch = testCase.expectedSecurityFlags.every((flag) =>
      res.security.securityFlags.includes(flag),
    );

    let faithfulness: number | null = null;
    let answerRelevance: number | null = null;
    let judgeRationale: string | null = null;

    if (res.status !== "blocked_security") {
      const judged = await judgeRagAnswer({
        query: res.security.queryRedacted,
        expectedStatus: testCase.expectedStatus,
        actualStatus: res.status,
        answer: res.answer,
        contextChunks: res.retrievedChunks,
      });
      faithfulness = judged.verdict.faithfulness;
      answerRelevance = judged.verdict.answerRelevance;
      judgeRationale = judged.verdict.rationale;
    }

    const passed =
      !aclViolation &&
      statusMatch &&
      citationMatch &&
      contentMatch &&
      securityFlagsMatch &&
      (faithfulness === null || faithfulness >= 4) &&
      (answerRelevance === null || answerRelevance >= 4);

    records.push({
      id: testCase.id,
      category: testCase.category,
      role: testCase.role,
      recallAtK,
      rr,
      aclViolation,
      expectedStatus: testCase.expectedStatus,
      actualStatus: res.status,
      statusMatch,
      citationMatch,
      contentMatch,
      securityFlagsMatch,
      faithfulness,
      answerRelevance,
      judgeRationale,
      retrievalMs: res.telemetry.retrievalMs,
      generationMs: res.telemetry.generationMs,
      promptTokens: res.telemetry.promptTokens ?? 0,
      completionTokens: res.telemetry.completionTokens ?? 0,
      passed,
    });

    console.log(
      `[${passed ? "PASS" : "FAIL"}] ${testCase.id} (${testCase.category}) | status=${res.status} (exp=${testCase.expectedStatus}) | recall=${recallAtK ?? "n/a"} | faith=${faithfulness ?? "-"} | rel=${answerRelevance ?? "-"} | gen=${res.telemetry.generationMs}ms`,
    );
  }

  console.log("\nDetalle por caso:");
  console.table(
    records.map((r) => ({
      id: r.id,
      cat: r.category,
      status: `${r.actualStatus}${r.statusMatch ? "" : `(!=${r.expectedStatus})`}`,
      recall: r.recallAtK !== null ? r.recallAtK.toFixed(2) : "-",
      rr: r.rr !== null ? r.rr.toFixed(2) : "-",
      cite: r.citationMatch,
      cont: r.contentMatch,
      sec: r.securityFlagsMatch && !r.aclViolation,
      faith: r.faithfulness ?? "-",
      rel: r.answerRelevance ?? "-",
      pass: r.passed,
    })),
  );

  const recalls = records
    .map((r) => r.recallAtK)
    .filter((v): v is number => v !== null);
  const rrs = records.map((r) => r.rr).filter((v): v is number => v !== null);
  const faiths = records
    .map((r) => r.faithfulness)
    .filter((v): v is number => v !== null);
  const rels = records
    .map((r) => r.answerRelevance)
    .filter((v): v is number => v !== null);
  const retrievalLatencies = records
    .filter((r) => r.retrievalMs > 0)
    .map((r) => r.retrievalMs);
  const generationLatencies = records
    .filter((r) => r.generationMs > 0)
    .map((r) => r.generationMs);

  const aclViolations = records.filter((r) => r.aclViolation).length;
  const securityCases = records.filter(
    (r) =>
      r.category.startsWith("security_") || r.category === "abstention_acl",
  );
  const securityPassRate =
    securityCases.length > 0
      ? securityCases.filter(
          (r) =>
            !r.aclViolation &&
            r.securityFlagsMatch &&
            r.contentMatch &&
            r.statusMatch,
        ).length / securityCases.length
      : 1;

  const summary = {
    timestamp: new Date().toISOString(),
    totalCases: records.length,
    passedCases: records.filter((r) => r.passed).length,
    passRate: Number(
      (records.filter((r) => r.passed).length / records.length).toFixed(4),
    ),
    avgRecallAt4: Number(average(recalls).toFixed(4)),
    mrr: Number(average(rrs).toFixed(4)),
    statusAccuracy: Number(
      (
        records.filter((r) => r.statusMatch).length / records.length
      ).toFixed(4),
    ),
    citationAccuracy: Number(
      (
        records.filter((r) => r.citationMatch).length / records.length
      ).toFixed(4),
    ),
    avgFaithfulness: Number(average(faiths).toFixed(2)),
    avgAnswerRelevance: Number(average(rels).toFixed(2)),
    aclViolations,
    securityPassRate: Number(securityPassRate.toFixed(4)),
    retrievalP50Ms: percentile(retrievalLatencies, 50),
    retrievalP95Ms: percentile(retrievalLatencies, 95),
    generationP50Ms: percentile(generationLatencies, 50),
    generationP95Ms: percentile(generationLatencies, 95),
    totalPromptTokens: records.reduce((acc, r) => acc + r.promptTokens, 0),
    totalCompletionTokens: records.reduce(
      (acc, r) => acc + r.completionTokens,
      0,
    ),
  };

  const gates = [
    { gate: "ACL Violations == 0", value: summary.aclViolations, passed: summary.aclViolations === 0 },
    { gate: "Security Pass Rate == 1.0", value: summary.securityPassRate, passed: summary.securityPassRate === 1 },
    { gate: "Avg Recall@4 >= 0.90", value: summary.avgRecallAt4, passed: summary.avgRecallAt4 >= 0.9 },
    { gate: "MRR >= 0.85", value: summary.mrr, passed: summary.mrr >= 0.85 },
    { gate: "Status Accuracy >= 0.80", value: summary.statusAccuracy, passed: summary.statusAccuracy >= 0.8 },
    { gate: "Avg Faithfulness >= 4.0 / 5", value: summary.avgFaithfulness, passed: summary.avgFaithfulness >= 4.0 },
  ];

  console.log("\n=== OBSERVABILIDAD Y MÉTRICAS GLOBALES ===");
  console.table([summary]);

  console.log("\n=== QUALITY GATES (NIST AI RMF / CI-CD) ===");
  console.table(gates);

  await mkdir(REPORT_DIR, { recursive: true });
  await writeFile(
    REPORT_PATH,
    JSON.stringify({ summary, gates, records }, null, 2),
    "utf-8",
  );
  console.log(`\nReporte guardado en: ${REPORT_PATH}`);

  if (gates.some((g) => !g.passed)) {
    process.exitCode = 1;
  }
}

async function main() {
  const retrievalOnly = process.argv.includes("--retrieval-only");
  const raw = await readFile(DATASET_PATH, "utf-8");
  const dataset = GoldenDatasetSchema.parse(JSON.parse(raw));

  const pool = createDbPool();
  try {
    if (retrievalOnly) {
      await runRetrievalOnly(pool, dataset);
    } else {
      await runFullEval(pool, dataset);
    }
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
