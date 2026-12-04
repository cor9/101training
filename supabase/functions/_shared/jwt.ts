import { createRemoteJWKSet, jwtVerify } from "jose";
import { env, required } from "./config.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
let jwks: ReturnType<typeof createRemoteJWKSet> | null = null;
let jwksUrl = "";

/**
 * Verifies a Supabase Auth access token (asymmetric signing keys via the project's JWKS) and returns the user id.
 * Only the cryptographically verified `sub` is used. user_metadata / app_metadata are NEVER consulted for authorization;
 * the caller must then be found in ca101_grad.admins (checked inside the database too).
 */
export async function verifyAccessToken(authHeader: string | null): Promise<string> {
  const m = /^Bearer ([A-Za-z0-9._-]{20,4096})$/.exec(authHeader ?? "");
  if (!m) throw new Error("no bearer token");
  const base = env("SUPABASE_URL");
  const url = env("JWKS_URL") ?? `${required("SUPABASE_URL")}/auth/v1/.well-known/jwks.json`;
  const issuer = env("JWT_ISSUER") ?? `${base}/auth/v1`;
  if (!jwks || jwksUrl !== url) { jwks = createRemoteJWKSet(new URL(url), { cooldownDuration: 30_000 }); jwksUrl = url; }
  const { payload } = await jwtVerify(m[1], jwks, { issuer, audience: "authenticated", algorithms: ["ES256", "RS256", "EdDSA"] });
  if (payload.role !== "authenticated" || payload.is_anonymous === true) throw new Error("not a signed-in user");
  if (typeof payload.sub !== "string" || !UUID_RE.test(payload.sub)) throw new Error("bad subject");
  return payload.sub;
}
