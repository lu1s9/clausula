import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createSignedSession,
  readSessionFromRequest,
  SESSION_COOKIE_NAME,
  verifySignedSessionToken,
} from "../src/security/session.js";

describe("Signed Demo Sessions HMAC-SHA256 (Anti-CWE-639)", () => {
  it("firma y verifica correctamente una sesión y preserva sid al cambiar rol", () => {
    const s1 = createSignedSession("empleado");
    const verified1 = verifySignedSessionToken(s1.token);
    assert.ok(verified1);
    assert.equal(verified1.role, "empleado");
    assert.equal(verified1.sid, s1.session.sid);

    const s2 = createSignedSession("auditor", verified1.sid);
    const verified2 = verifySignedSessionToken(s2.token);
    assert.ok(verified2);
    assert.equal(verified2.role, "auditor");
    assert.equal(verified2.sid, verified1.sid);
  });

  it("rechaza fail-closed un token manipulado (escalación empleado -> ciso)", () => {
    const { token, session } = createSignedSession("empleado");
    const [, originalSig] = token.split(".");
    const forgedPayload = Buffer.from(
      JSON.stringify({ ...session, role: "ciso" }),
      "utf-8",
    ).toString("base64url");

    const forgedToken = `${forgedPayload}.${originalSig}`;
    assert.equal(verifySignedSessionToken(forgedToken), null);
  });

  it("extrae y verifica la cookie desde un Request estándar", () => {
    const { token, session } = createSignedSession("ciso");
    const req = new Request("http://127.0.0.1:3000/api/ask", {
      headers: {
        cookie: `foo=bar; ${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
      },
    });
    const verified = readSessionFromRequest(req);
    assert.ok(verified);
    assert.equal(verified.role, "ciso");
    assert.equal(verified.sid, session.sid);
  });
});
