import { NextResponse } from "next/server";
import { env } from "../../../config/env.js";
import { getDbPool } from "../../../db/singleton.js";

export const dynamic = "force-dynamic";

export async function GET() {
  const pool = getDbPool();
  let postgresOk = false;
  let totalChunks = 0;
  let activeDocs = 0;
  let llmOk = false;

  try {
    const dbRes = await pool.query<{ chunks: string; active_docs: string }>(
      `
      SELECT
        COUNT(*)::text AS chunks,
        COUNT(DISTINCT CASE WHEN status = 'active' THEN doc_id END)::text AS active_docs
      FROM grc_chunks;
      `,
    );
    postgresOk = true;
    totalChunks = Number(dbRes.rows[0]?.chunks ?? 0);
    activeDocs = Number(dbRes.rows[0]?.active_docs ?? 0);
  } catch {
    postgresOk = false;
  }

  if (env.LLM_PROVIDER === "openrouter") {
    llmOk = Boolean(env.OPENROUTER_API_KEY);
  } else {
    try {
      const res = await fetch(`${env.OLLAMA_BASE_URL}/api/tags`, {
        signal: AbortSignal.timeout(2500),
      });
      llmOk = res.ok;
    } catch {
      llmOk = false;
    }
  }

  return NextResponse.json({
    ok: postgresOk && llmOk,
    postgres: {
      ok: postgresOk,
      hosted: Boolean(env.DATABASE_URL),
      totalChunks,
      activeDocs,
    },
    ai: {
      ok: llmOk,
      llmProvider: env.LLM_PROVIDER,
      embedProvider: env.resolvedEmbedProvider,
      judgeProvider: env.resolvedJudgeProvider,
      embedModel: env.activeEmbedModel,
      chatModel: env.activeChatModel,
      judgeModel: env.activeJudgeModel,
    },
  });
}
