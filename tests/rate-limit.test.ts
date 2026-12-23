import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import {
  checkAskRateLimit,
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
});
