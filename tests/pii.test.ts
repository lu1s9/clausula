import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { passesLuhnCheck, redactPii } from "../src/security/pii.js";

describe("PII Masking & DLP (LFPDPPP / LGPDPPSO / ASVS V7.1.1)", () => {
  it("redacta los 5 tipos estándar de PII sin filtrar datos originales", () => {
    const input =
      "Cliente ana.prueba@ejemplo.mx, CURP GOMA850101HDFRRL09, RFC GOMA850101AB1, tarjeta 4111-1111-1111-1111 y tel +52 55 1234 5678.";
    const res = redactPii(input);

    assert.equal(res.hadPii, true);
    assert.ok(res.redactedText.includes("[REDACTED_EMAIL]"));
    assert.ok(res.redactedText.includes("[REDACTED_CURP]"));
    assert.ok(res.redactedText.includes("[REDACTED_RFC]"));
    assert.ok(res.redactedText.includes("[REDACTED_CARD]"));
    assert.ok(res.redactedText.includes("[REDACTED_PHONE]"));
    assert.equal(res.redactedText.includes("ana.prueba@ejemplo.mx"), false);
    assert.equal(res.redactedText.includes("GOMA850101HDFRRL09"), false);
    assert.equal(res.redactedText.includes("4111-1111-1111-1111"), false);
    assert.equal(res.findings.length, 5);
  });

  it("aplica boosters contextuales para CURP y RFC con errores de dedo (evita False Negatives)", () => {
    const input =
      "este es mi curp: ASLO940317HDFRA01 este mi correo: demo@test.mx rfc: OISF048322HDFRZ01";
    const res = redactPii(input);

    assert.ok(res.redactedText.includes("curp: [REDACTED_CURP]"));
    assert.ok(res.redactedText.includes("[REDACTED_EMAIL]"));
    assert.ok(res.redactedText.includes("rfc: [REDACTED_RFC]"));
    assert.equal(res.redactedText.includes("ASLO940317HDFRA01"), false);
    assert.equal(res.redactedText.includes("OISF048322HDFRZ01"), false);
  });

  it("valida Luhn para tarjetas y evita falsos positivos con folios largos", () => {
    assert.equal(passesLuhnCheck("4111111111111111"), true);
    assert.equal(passesLuhnCheck("4111111111111112"), false);

    const nonCard = "Folio interno de auditoría 4111111111111112 bajo PR.DS-11";
    const res = redactPii(nonCard);
    assert.equal(res.hadPii, false);
    assert.equal(res.redactedText, nonCard);
  });
});
