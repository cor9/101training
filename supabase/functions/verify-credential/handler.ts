// PUBLIC endpoint (verify_jwt = false: there is no user to authenticate). Everything is fail-closed:
//  - disabled unless VERIFY_ENABLED=true
//  - POST only; token travels in the JSON body (never a query string); body is never logged
//  - every invalid input yields the same generic not_found result
//  - responses are no-store / noindex
import { allowedOrigins as _a, keyBytes, verifyEnabled } from "../_shared/config.ts";
import { hmacSha256, toHex } from "../_shared/crypto.ts";
import { closeDb, pgCode, withRole } from "../_shared/db.ts";
import { clientIp, corsHeaders, HttpError, json, originAllowed, readJson } from "../_shared/http.ts";

void _a;

const PUBLIC_STATUSES = new Set(["verified", "revoked", "not_found", "rate_limited"]);

export async function handler(req: Request): Promise<Response> {
  if (req.method === "OPTIONS") {
    return originAllowed(req) && req.headers.get("origin")
      ? new Response(null, { status: 204, headers: corsHeaders(req) })
      : new Response(null, { status: 403 });
  }
  if (req.method !== "POST") return json(req, 405, { status: "unavailable" });
  if (!verifyEnabled()) return json(req, 503, { status: "unavailable" });
  if (!originAllowed(req)) return json(req, 403, { status: "unavailable" });

  let tokenInput = "";
  try {
    const body = await readJson(req, 1024) as { token?: unknown };
    if (typeof body?.token === "string") tokenInput = body.token.slice(0, 256);
  } catch (e) {
    if (!(e instanceof HttpError) || e.status === 413) return json(req, 400, { status: "not_found" });
    // malformed JSON is treated like any other invalid lookup (still rate limited below)
  }

  try {
    const digest = await hmacSha256(keyBytes("TOKEN_HMAC_KEY"), tokenInput);
    const ipHash = toHex(await hmacSha256(keyBytes("IP_HMAC_KEY"), clientIp(req))).slice(0, 32);
    const result = await withRole("ca101_verify", async (tx) => {
      const rows = await tx`select ca101_grad.verify_attempt(${ipHash}, ${digest}) as r`;
      return rows[0].r as Record<string, unknown>;
    });
    const status = String(result?.status);
    if (!PUBLIC_STATUSES.has(status)) return json(req, 503, { status: "unavailable" });
    return json(req, status === "rate_limited" ? 429 : 200, result);
  } catch (e) {
    // Log an error class only: never the request, token, digest or SQL parameters.
    console.error("verify_error", e instanceof Error ? e.name : "unknown", pgCode(e));
    await closeDb().catch(() => {});
    return json(req, 503, { status: "unavailable" });
  }
}
