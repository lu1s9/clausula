import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { env } from "../config/env.js";
import { RoleSchema, type Role } from "../types/grc.js";

export const SESSION_COOKIE_NAME = "clausula_session";
export const SESSION_TTL_SECONDS = 60 * 60 * 24; // 24 horas

const SessionPayloadSchema = z.object({
  sid: z.string().uuid(),
  role: RoleSchema,
  iat: z.number().int().positive(),
  exp: z.number().int().positive(),
});

export type VerifiedSession = z.infer<typeof SessionPayloadSchema>;

function signPayload(encodedPayload: string): string {
  return createHmac("sha256", env.SESSION_SECRET)
    .update(encodedPayload)
    .digest("base64url");
}

/**
 * Crea un token de sesión compacto firmado con HMAC-SHA256 (`payload.signature`).
 * Preserva el mismo `sid` al cambiar de persona demo para mantener el historial de la sesión.
 */
export function createSignedSession(
  role: Role,
  existingSid?: string,
): { token: string; session: VerifiedSession } {
  const nowSec = Math.floor(Date.now() / 1000);
  const session: VerifiedSession = {
    sid: existingSid && z.string().uuid().safeParse(existingSid).success
      ? existingSid
      : randomUUID(),
    role,
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SECONDS,
  };

  const encoded = Buffer.from(JSON.stringify(session), "utf-8").toString(
    "base64url",
  );
  const signature = signPayload(encoded);

  return {
    token: `${encoded}.${signature}`,
    session,
  };
}

/**
 * Verifica firma criptográfica (tiempo constante con timingSafeEqual), expiración y esquema Zod.
 * Retorna null ante cualquier manipulación o expiración (Fail-Closed).
 */
export function verifySignedSessionToken(
  token: string | undefined,
): VerifiedSession | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [encoded, providedSig] = parts;
  if (!encoded || !providedSig) return null;

  const expectedSig = signPayload(encoded);
  const a = Buffer.from(providedSig, "utf-8");
  const b = Buffer.from(expectedSig, "utf-8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const raw: unknown = JSON.parse(
      Buffer.from(encoded, "base64url").toString("utf-8"),
    );
    const parsed = SessionPayloadSchema.safeParse(raw);
    if (!parsed.success) return null;

    const nowSec = Math.floor(Date.now() / 1000);
    if (parsed.data.exp <= nowSec) return null;

    return parsed.data;
  } catch {
    return null;
  }
}

/**
 * Extrae y verifica la cookie `clausula_session` desde el header Cookie de una Request estándar.
 */
export function readSessionFromRequest(
  request: Request,
): VerifiedSession | null {
  const cookieHeader = request.headers.get("cookie");
  if (!cookieHeader) return null;

  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const name = part.slice(0, eqIdx).trim();
    if (name !== SESSION_COOKIE_NAME) continue;
    const value = decodeURIComponent(part.slice(eqIdx + 1).trim());
    return verifySignedSessionToken(value);
  }

  return null;
}

export function isSecureCookieContext(request: Request): boolean {
  return (
    request.url.startsWith("https://") ||
    request.headers.get("x-forwarded-proto") === "https" ||
    process.env.VERCEL === "1"
  );
}
