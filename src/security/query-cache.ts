import { createHash } from "node:crypto";
import { env } from "../config/env.js";
import type { AgentToolTraceEntry } from "../agent/grc-agent.js";
import type {
  RagCoverageStatus,
  RejectedCitation,
  VerifiedCitation,
} from "../generation/rag-answer.js";
import type { Role } from "../types/grc.js";

const CACHE_SCHEMA_VERSION = "v1";
const MAX_MEMORY_CACHE_ENTRIES = 200;

export interface CachedAskPayload {
  mode: "classic" | "agentic";
  query: string;
  role: Role;
  status: RagCoverageStatus;
  answer: string;
  missingInfo: string | null;
  guardrailNote: string | null;
  verifiedCitations: VerifiedCitation[];
  rejectedCitations: RejectedCitation[];
  toolTrace: AgentToolTraceEntry[];
  securityFlags: string[];
  model: string;
  usedReranker: boolean;
  stepsExecuted: number;
  toolCallsExecuted: number;
  cachedAtIso: string;
}

export interface QueryCacheKeyParams {
  role: Role;
  mode: "classic" | "agentic";
  status?: string;
  useReranker: boolean;
  topK: number;
  queryRedacted: string;
  model?: string;
}

interface MemoryCacheEntry {
  value: CachedAskPayload;
  expiresAtMs: number;
}

const memoryCache = new Map<string, MemoryCacheEntry>();

export function resetInMemoryQueryCache(): void {
  memoryCache.clear();
}

/**
 * Normaliza preguntas equivalentes ("¿Qué son los derechos ARCO?" === "que son los derechos arco")
 * para maximizar el hit rate de caché exacta sin falsos positivos semánticos.
 */
export function normalizeQueryForCache(rawQuery: string): string {
  return rawQuery
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[¿?¡!.,;:()[\]"'«»]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Construye una clave de caché estrictamente aislada por rol (Anti-BOLA / Anti-Cache-Poisoning).
 * Un 'empleado' jamás puede recibir una respuesta cacheada generada para 'auditor' o 'ciso'.
 */
export function buildQueryCacheKey(params: QueryCacheKeyParams): string {
  const normalizedQuery = normalizeQueryForCache(params.queryRedacted);
  const modelId = params.model ?? env.activeChatModel;
  const docStatus = params.status ?? "active";
  const rerankFlag = params.mode === "classic" && params.useReranker ? "rr1" : "rr0";
  const topKPart = params.mode === "classic" ? `k${params.topK}` : "kagent";

  const digest = createHash("sha256")
    .update(
      [
        CACHE_SCHEMA_VERSION,
        params.role,
        params.mode,
        docStatus,
        rerankFlag,
        topKPart,
        modelId,
        normalizedQuery,
      ].join("|"),
    )
    .digest("hex")
    .slice(0, 32);

  return `clausula:qcache:${CACHE_SCHEMA_VERSION}:${params.role}:${params.mode}:${digest}`;
}

async function upstashGet(key: string): Promise<string | null> {
  const res = await fetch(
    `${env.UPSTASH_REDIS_REST_URL}/get/${encodeURIComponent(key)}`,
    {
      method: "GET",
      headers: {
        Authorization: `Bearer ${env.UPSTASH_REDIS_REST_TOKEN}`,
      },
      signal: AbortSignal.timeout(2500),
    },
  );

  if (!res.ok) {
    throw new Error(`Upstash GET HTTP ${res.status}`);
  }

  const data = (await res.json()) as { result?: string | null };
  return typeof data.result === "string" ? data.result : null;
}

async function upstashSetEx(
  key: string,
  ttlSeconds: number,
  value: string,
): Promise<void> {
  const res = await fetch(`${env.UPSTASH_REDIS_REST_URL}/pipeline`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.UPSTASH_REDIS_REST_TOKEN}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify([["SET", key, value, "EX", ttlSeconds]]),
    signal: AbortSignal.timeout(2500),
  });

  if (!res.ok) {
    throw new Error(`Upstash SET HTTP ${res.status}`);
  }
}

export async function getCachedAskResponse(
  params: QueryCacheKeyParams,
  options?: { forceMemory?: boolean },
): Promise<CachedAskPayload | null> {
  if (env.QUERY_CACHE_TTL_SECONDS <= 0) return null;

  const key = buildQueryCacheKey(params);
  const useUpstash =
    !options?.forceMemory &&
    Boolean(env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN);

  if (useUpstash) {
    try {
      const raw = await upstashGet(key);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as CachedAskPayload;
      // Validación defensiva adicional contra corrupción o mismatch de rol
      if (parsed.role !== params.role || parsed.mode !== params.mode) {
        return null;
      }
      return parsed;
    } catch {
      // Fallback silencioso a memoria en caso de micro-corte de Upstash
    }
  }

  const entry = memoryCache.get(key);
  if (!entry) return null;
  if (entry.expiresAtMs <= Date.now()) {
    memoryCache.delete(key);
    return null;
  }
  if (entry.value.role !== params.role || entry.value.mode !== params.mode) {
    return null;
  }
  return entry.value;
}

export async function setCachedAskResponse(
  params: QueryCacheKeyParams,
  payload: CachedAskPayload,
  options?: { ttlSeconds?: number; forceMemory?: boolean },
): Promise<void> {
  const ttlSeconds = options?.ttlSeconds ?? env.QUERY_CACHE_TTL_SECONDS;
  if (ttlSeconds <= 0) return;
  if (payload.role !== params.role || payload.mode !== params.mode) return;

  const key = buildQueryCacheKey(params);
  const serialized = JSON.stringify(payload);
  const useUpstash =
    !options?.forceMemory &&
    Boolean(env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN);

  if (useUpstash) {
    try {
      await upstashSetEx(key, ttlSeconds, serialized);
      return;
    } catch {
      // Fallback silencioso a memoria
    }
  }

  if (memoryCache.size >= MAX_MEMORY_CACHE_ENTRIES) {
    const oldestKey = memoryCache.keys().next().value;
    if (oldestKey) memoryCache.delete(oldestKey);
  }
  memoryCache.set(key, {
    value: payload,
    expiresAtMs: Date.now() + ttlSeconds * 1000,
  });
}
