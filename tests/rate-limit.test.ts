import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import {
  checkAskRateLimit,
  checkDailyGlobalBudget,
  extractClientIdentifier,
  resetInMemoryRateLimits,
} from "../src/security/rate-limit.js";

describe("Rate Limiting & Daily Circuit Breaker (OWASP LLM10 / FinOps)", () => {
  beforeEach(() => {
    resetInMemoryRateLimits();
  });

  it("bloquea al cliente al exceder maxRequests en su ventana", async () => {
    const opts = {
      maxRequests: 2,
      windowSeconds: 60,
      dailyBudget: 100,
      forceMemory: true,
    };

    const r1 = await checkAskRateLimit("client-a", opts);
    const r2 = await checkAskRateLimit("client-a", opts);
    const r3 = await checkAskRateLimit("client-a", opts);

    assert.equal(r1.allowed, true);
    assert.equal(r1.remaining, 1);
    assert.equal(r2.allowed, true);
    assert.equal(r2.remaining, 0);
    assert.equal(r3.allowed, false);
    assert.equal(r3.reason, "client_rate_limit");
  });

  it("activa el Circuit Breaker global diario entre distintos clientes", async () => {
    const opts = {
      maxRequests: 10,
      windowSeconds: 60,
      dailyBudget: 2,
      forceMemory: true,
    };

    assert.equal((await checkAskRateLimit("client-1", opts)).allowed, true);
    assert.equal((await checkAskRateLimit("client-2", opts)).allowed, true);
    const blocked = await checkAskRateLimit("client-3", opts);

    assert.equal(blocked.allowed, false);
    assert.equal(blocked.reason, "daily_global_budget");
  });

  it("mantiene el mismo identificador por IP aunque el atacante borre su cookie de sesión", () => {
    const req1 = new Request("https://clausula.example/api/ask", {
      headers: { "x-forwarded-for": "203.0.113.42, 10.0.0.1" },
    });
    const req2 = new Request("https://clausula.example/api/ask", {
      headers: { "x-forwarded-for": "203.0.113.42" },
    });
    const reqCf = new Request("https://clausula.example/api/ask", {
      headers: {
        "cf-connecting-ip": "203.0.113.42",
        "x-forwarded-for": "198.51.100.9",
      },
    });

    const id1 = extractClientIdentifier(req1, "session-aaa");
    const id2 = extractClientIdentifier(req2, "session-bbb");
    const idCf = extractClientIdentifier(reqCf, "session-ccc");

    assert.equal(id1, id2);
    assert.equal(id1, idCf);
  });

  it("permite verificar cuota por cliente sin consumir el presupuesto diario en Cache HIT", async () => {
    const r1 = await checkAskRateLimit("cache-user", {
      maxRequests: 5,
      windowSeconds: 60,
      skipDailyBudget: true,
      forceMemory: true,
    });
    assert.equal(r1.allowed, true);

    const budget1 = await checkDailyGlobalBudget({
      dailyBudget: 1,
      forceMemory: true,
    });
    const budget2 = await checkDailyGlobalBudget({
      dailyBudget: 1,
      forceMemory: true,
    });
    assert.equal(budget1.allowed, true);
    assert.equal(budget2.allowed, false);
    assert.equal(budget2.reason, "daily_global_budget");
  });
});
