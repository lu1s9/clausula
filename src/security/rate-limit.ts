import { createHash } from "node:crypto";
import { env } from "../config/env.js";

export interface RateLimitDecision {
  allowed: boolean;
  reason?: "client_rate_limit" | "daily_global_budget";
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
  backend: "upstash-redis" | "memory";
}

interface MemoryBucket {
  count: number;
  resetAtMs: number;
}

const memoryStore = new Map<string, MemoryBucket>();

export function resetInMemoryRateLimits(): void {
  memoryStore.clear();
}

function hashClientKey(rawKey: string): string {
  // Nunca persistimos IPs en texto claro en Redis/logs (Data Minimization)
  return createHash("sha256")
    .update(`${env.SESSION_SECRET}:${rawKey}`)
    .digest("hex")
    .slice(0, 24);
}

export function extractClientIdentifier(
  request: Request,
  sessionId?: string,
): string {
  // Priorizamos IP real del edge (Cloudflare / Vercel) para que borrar cookies
  // no reinicie el bucket de Rate Limit (OWASP LLM10 — Anti-Cookie-Reset).
  const cfIp = request.headers.get("cf-connecting-ip")?.trim();
  const forwarded = request.headers
    .get("x-forwarded-for")
    ?.split(",")[0]
    ?.trim();
  const realIp = request.headers.get("x-real-ip")?.trim();
  const ip = cfIp || forwarded || realIp;

  if (ip) {
    return hashClientKey(`ip:${ip}`);
  }
  return hashClientKey(`local:${sessionId ?? "anonymous"}`);
}

function secondsUntilNextUtcDay(nowMs: number): number {
  const now = new Date(nowMs);
  const nextMidnight = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate() + 1,
    0,
    0,
    0,
  );
  return Math.max(60, Math.ceil((nextMidnight - nowMs) / 1000));
}

function utcDateKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

function consumeInMemory(
  key: string,
  ttlSeconds: number,
  nowMs: number,
): { count: number; retryAfterSeconds: number } {
  const existing = memoryStore.get(key);
  if (!existing || existing.resetAtMs <= nowMs) {
    const resetAtMs = nowMs + ttlSeconds * 1000;
    memoryStore.set(key, { count: 1, resetAtMs });
    return { count: 1, retryAfterSeconds: ttlSeconds };
  }
  existing.count += 1;
  return {
    count: existing.count,
    retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAtMs - nowMs) / 1000)),
  };
}

async function consumeUpstashCounter(
  key: string,
  ttlSeconds: number,
): Promise<{ count: number; retryAfterSeconds: number }> {
  const url = `${env.UPSTASH_REDIS_REST_URL}/pipeline`;
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.UPSTASH_REDIS_REST_TOKEN}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify([
      ["INCR", key],
      ["TTL", key],
    ]),
    signal: AbortSignal.timeout(3000),
  });

  if (!response.ok) {
    throw new Error(`Upstash HTTP ${response.status}`);
  }

  const results = (await response.json()) as Array<{ result?: number }>;
  const count = Number(results[0]?.result ?? 1);
  let ttl = Number(results[1]?.result ?? -1);

  if (count === 1 || ttl < 0) {
    await fetch(`${env.UPSTASH_REDIS_REST_URL}/expire/${encodeURIComponent(key)}/${ttlSeconds}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.UPSTASH_REDIS_REST_TOKEN}`,
      },
      signal: AbortSignal.timeout(3000),
    });
    ttl = ttlSeconds;
  }

  return { count, retryAfterSeconds: Math.max(1, ttl) };
}

/**
 * Protección dual contra abuso económico y DoS (OWASP LLM10 — Unbounded Consumption):
 * 1) Cuota por cliente/ventana (ej. 10 consultas / 10 min)
 * 2) Circuit Breaker diario global (ej. 250 consultas / día UTC)
 *
 * Usa Upstash Redis REST API cuando está configurado y cae con elegancia a memoria en local.
 */
export async function checkAskRateLimit(
  clientKey: string,
  overrides?: {
    maxRequests?: number;
    windowSeconds?: number;
    dailyBudget?: number;
    forceMemory?: boolean;
    skipDailyBudget?: boolean;
  },
): Promise<RateLimitDecision> {
  const nowMs = Date.now();
  const maxRequests = overrides?.maxRequests ?? env.RATE_LIMIT_MAX_REQUESTS;
  const windowSeconds =
    overrides?.windowSeconds ?? env.RATE_LIMIT_WINDOW_SECONDS;
  const dailyBudget =
    overrides?.dailyBudget ?? env.DAILY_GLOBAL_BUDGET_REQUESTS;

  const useUpstash =
    !overrides?.forceMemory &&
    Boolean(env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN);

  const clientRedisKey = `clausula:rl:client:${clientKey}`;
  const dailyRedisKey = `clausula:rl:daily:${utcDateKey(nowMs)}`;
  const dailyTtl = secondsUntilNextUtcDay(nowMs);

  const runCounter = async (
    key: string,
    ttl: number,
  ): Promise<{
    count: number;
    retryAfterSeconds: number;
    backend: "upstash-redis" | "memory";
  }> => {
    if (useUpstash) {
      try {
        const res = await consumeUpstashCounter(key, ttl);
        return { ...res, backend: "upstash-redis" };
      } catch {
        // Fallback seguro a memoria si Upstash tiene un micro-corte transitorio
      }
    }
    return { ...consumeInMemory(key, ttl, nowMs), backend: "memory" };
  };

  const clientStatus = await runCounter(clientRedisKey, windowSeconds);
  if (clientStatus.count > maxRequests) {
    return {
      allowed: false,
      reason: "client_rate_limit",
      limit: maxRequests,
      remaining: 0,
      retryAfterSeconds: clientStatus.retryAfterSeconds,
      backend: clientStatus.backend,
    };
  }

  if (!overrides?.skipDailyBudget) {
    const dailyStatus = await runCounter(dailyRedisKey, dailyTtl);
    if (dailyStatus.count > dailyBudget) {
      return {
        allowed: false,
        reason: "daily_global_budget",
        limit: dailyBudget,
        remaining: 0,
        retryAfterSeconds: dailyStatus.retryAfterSeconds,
        backend: dailyStatus.backend,
      };
    }
  }

  return {
    allowed: true,
    limit: maxRequests,
    remaining: Math.max(0, maxRequests - clientStatus.count),
    retryAfterSeconds: clientStatus.retryAfterSeconds,
    backend: clientStatus.backend,
  };
}

/**
 * Consume 1 unidad del Circuit Breaker diario global (solo en Cache MISS que invocará al LLM).
 */
export async function checkDailyGlobalBudget(overrides?: {
  dailyBudget?: number;
  forceMemory?: boolean;
}): Promise<RateLimitDecision> {
  const nowMs = Date.now();
  const dailyBudget =
    overrides?.dailyBudget ?? env.DAILY_GLOBAL_BUDGET_REQUESTS;
  const useUpstash =
    !overrides?.forceMemory &&
    Boolean(env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN);

  const dailyRedisKey = `clausula:rl:daily:${utcDateKey(nowMs)}`;
  const dailyTtl = secondsUntilNextUtcDay(nowMs);

  let status: {
    count: number;
    retryAfterSeconds: number;
    backend: "upstash-redis" | "memory";
  };

  if (useUpstash) {
    try {
      const res = await consumeUpstashCounter(dailyRedisKey, dailyTtl);
      status = { ...res, backend: "upstash-redis" };
    } catch {
      status = { ...consumeInMemory(dailyRedisKey, dailyTtl, nowMs), backend: "memory" };
    }
  } else {
    status = { ...consumeInMemory(dailyRedisKey, dailyTtl, nowMs), backend: "memory" };
  }

  if (status.count > dailyBudget) {
    return {
      allowed: false,
      reason: "daily_global_budget",
      limit: dailyBudget,
      remaining: 0,
      retryAfterSeconds: status.retryAfterSeconds,
      backend: status.backend,
    };
  }

  return {
    allowed: true,
    limit: dailyBudget,
    remaining: Math.max(0, dailyBudget - status.count),
    retryAfterSeconds: status.retryAfterSeconds,
    backend: status.backend,
  };
}
