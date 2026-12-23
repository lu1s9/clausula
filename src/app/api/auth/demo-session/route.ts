import { NextResponse } from "next/server";
import { z } from "zod";
import {
  createSignedSession,
  isSecureCookieContext,
  readSessionFromRequest,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
} from "../../../../security/session.js";
import { RoleSchema } from "../../../../types/grc.js";

export const dynamic = "force-dynamic";

const DemoSessionBodySchema = z
  .object({
    role: RoleSchema,
  })
  .strict();

function attachSessionCookie(
  response: NextResponse,
  token: string,
  request: Request,
) {
  response.cookies.set({
    name: SESSION_COOKIE_NAME,
    value: token,
    httpOnly: true,
    sameSite: "lax",
    secure: isSecureCookieContext(request),
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
}

/**
 * Devuelve la sesión firmada actual. Si el visitante aún no tiene cookie,
 * inicializa automáticamente una sesión segura con el rol mínimo ('empleado').
 */
export async function GET(request: Request) {
  const existing = readSessionFromRequest(request);
  if (existing) {
    return NextResponse.json({
      authenticated: true,
      role: existing.role,
      sessionId: existing.sid,
    });
  }

  const { token, session } = createSignedSession("empleado");
  const response = NextResponse.json({
    authenticated: true,
    role: session.role,
    sessionId: session.sid,
  });
  attachSessionCookie(response, token, request);
  return response;
}

/**
 * Cambia la persona de demostración emitiendo una nueva cookie HttpOnly firmada
 * con HMAC-SHA256 en servidor (conservando el mismo sessionId para los Audit Logs).
 */
export async function POST(request: Request) {
  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return NextResponse.json({ error: "Cuerpo JSON inválido." }, { status: 400 });
  }

  const parsed = DemoSessionBodySchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Rol inválido. Usa 'empleado', 'auditor' o 'ciso'." },
      { status: 400 },
    );
  }

  const existing = readSessionFromRequest(request);
  const { token, session } = createSignedSession(
    parsed.data.role,
    existing?.sid,
  );

  const response = NextResponse.json({
    authenticated: true,
    role: session.role,
    sessionId: session.sid,
  });
  attachSessionCookie(response, token, request);
  return response;
}
