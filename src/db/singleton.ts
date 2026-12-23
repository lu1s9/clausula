import type { Pool } from "pg";
import { createDbPool } from "./client.js";

const globalForDb = globalThis as typeof globalThis & {
  __clausulaPool?: Pool;
};

/**
 * Pool singleton para Next.js App Router: evita agotar conexiones en PostgreSQL
 * durante Hot Module Replacement (HMR) en desarrollo.
 */
export function getDbPool(): Pool {
  if (!globalForDb.__clausulaPool) {
    globalForDb.__clausulaPool = createDbPool();
  }
  return globalForDb.__clausulaPool;
}
