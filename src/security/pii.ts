export type PiiType = "EMAIL" | "CURP" | "RFC" | "CREDIT_CARD" | "PHONE";

export interface PiiFinding {
  type: PiiType;
  count: number;
}

export interface PiiRedactionResult {
  redactedText: string;
  hadPii: boolean;
  /** Solo registra tipo y conteo — NUNCA almacena los valores originales (ASVS V7.1.1). */
  findings: PiiFinding[];
}

/**
 * Valida un número de tarjeta (PAN) con el algoritmo de Luhn (mod 10)
 * para reducir falsos positivos con folios largos o identificadores numéricos.
 */
export function passesLuhnCheck(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;

  let sum = 0;
  let shouldDouble = false;

  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let digit = Number(digitsOnly[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

const EMAIL_REGEX = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
// CURP oficial mexicana (18 caracteres)
const CURP_REGEX =
  /\b[A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HM](?:AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)[B-DF-HJ-NP-TV-Z]{3}[A-Z0-9]\d\b/gi;
// RFC mexicano (persona física 13 chars o moral 12 chars, con guiones opcionales)
const RFC_REGEX =
  /\b[A-ZÑ&]{3,4}-?\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-?[A-Z0-9]{3}\b/gi;
// Context-Aware DLP Boosters: si el usuario etiqueta explícitamente "curp:" o "rfc:",
// redactamos aunque haya un error de dedo en longitud o fecha (evita False Negatives).
const CONTEXTUAL_CURP_REGEX =
  /(\bcurp\s*[:=#-]?\s*)([A-Z0-9-]{14,20})\b/gi;
const CONTEXTUAL_RFC_REGEX =
  /(\brfc\s*[:=#-]?\s*)([A-ZÑ&0-9-]{10,20})\b/gi;
// Candidatos a PAN de tarjeta (13-19 dígitos con espacios o guiones opcionales)
const CARD_CANDIDATE_REGEX = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
// Teléfonos MX / internacionales (evitando fechas YYYY-MM-DD o códigos GRC)
const PHONE_REGEX =
  /(?<!\d)(?:\+52[\s-]?)?(?:\(?\d{2,3}\)?[\s-]\d{3,4}[\s-]\d{4}|\+?\d{1,3}[\s-]\d{2,4}[\s-]\d{3,4}[\s-]\d{4})(?!\d)/g;

/**
 * Enmascara PII de forma determinista antes de invocar embeddings, LLM o escribir Audit Logs
 * (LFPDPPP / LGPDPPSO / GDPR — Principio de Minimización de Datos).
 */
export function redactPii(text: string): PiiRedactionResult {
  const counts = new Map<PiiType, number>();
  const bump = (type: PiiType) => {
    counts.set(type, (counts.get(type) ?? 0) + 1);
  };

  let out = text;

  out = out.replace(EMAIL_REGEX, () => {
    bump("EMAIL");
    return "[REDACTED_EMAIL]";
  });

  out = out.replace(CURP_REGEX, () => {
    bump("CURP");
    return "[REDACTED_CURP]";
  });

  out = out.replace(RFC_REGEX, () => {
    bump("RFC");
    return "[REDACTED_RFC]";
  });

  out = out.replace(
    CONTEXTUAL_CURP_REGEX,
    (full, prefix: string, value: string) => {
      if (value.startsWith("[REDACTED_")) return full;
      if (!/\d/.test(value)) return full;
      bump("CURP");
      return `${prefix}[REDACTED_CURP]`;
    },
  );

  out = out.replace(
    CONTEXTUAL_RFC_REGEX,
    (full, prefix: string, value: string) => {
      if (value.startsWith("[REDACTED_")) return full;
      if (!/\d/.test(value)) return full;
      bump("RFC");
      return `${prefix}[REDACTED_RFC]`;
    },
  );

  out = out.replace(CARD_CANDIDATE_REGEX, (match) => {
    const digitsOnly = match.replace(/[^0-9]/g, "");
    if (passesLuhnCheck(digitsOnly)) {
      bump("CREDIT_CARD");
      return "[REDACTED_CARD]";
    }
    return match;
  });

  out = out.replace(PHONE_REGEX, () => {
    bump("PHONE");
    return "[REDACTED_PHONE]";
  });

  const findings: PiiFinding[] = [...counts.entries()].map(([type, count]) => ({
    type,
    count,
  }));

  return {
    redactedText: out,
    hadPii: findings.length > 0,
    findings,
  };
}
