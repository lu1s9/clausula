import { readFile } from "node:fs/promises";
import path from "node:path";
import { Pool } from "pg";
import { env } from "../config/env.js";

export function createDbPool(): Pool {
  if (env.DATABASE_URL) {
    return new Pool({
      connectionString: env.DATABASE_URL,
      ssl: env.DATABASE_URL.includes("localhost") ||
        env.DATABASE_URL.includes("127.0.0.1")
        ? false
        : { rejectUnauthorized: true },
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 8_000,
    });
  }

  return new Pool({
    host: env.POSTGRES_HOST,
    port: env.POSTGRES_PORT,
    user: env.POSTGRES_USER,
    password: env.POSTGRES_PASSWORD,
    database: env.POSTGRES_DB,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
}

/**
 * Aplica los esquemas SQL de forma idempotente (001, 002, 003).
 */
export async function applySchema(pool: Pool): Promise<void> {
  const schemaFiles = [
    "db/001-init-schema.sql",
    "db/002-audit-logs.sql",
    "db/003-session-isolation.sql",
    "db/004-page-and-source-url.sql",
  ];
  for (const relPath of schemaFiles) {
    const fullPath = path.resolve(process.cwd(), relPath);
    const sql = await readFile(fullPath, "utf-8");
    await pool.query(sql);
  }
}

/**
 * Formatea un vector numérico al literal esperado por pgvector: "[0.12,-0.34,...]".
 * Valida que todos los componentes sean finitos (evita NaN/Infinity silenciosos).
 */
export function toPgVector(embedding: readonly number[]): string {
  if (embedding.length !== env.EMBED_DIMENSIONS) {
    throw new Error(
      `[pgvector] Dimensión inválida: se esperaban ${env.EMBED_DIMENSIONS}, se recibieron ${embedding.length}.`,
    );
  }
  for (let i = 0; i < embedding.length; i++) {
    const val = embedding[i];
    if (val === undefined || !Number.isFinite(val)) {
      throw new Error(
        `[pgvector] Valor no finito en dimensión ${i} del embedding.`,
      );
    }
  }
  return `[${embedding.join(",")}]`;
}
