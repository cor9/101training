// LOCAL E2E HARNESS ONLY. Serves the real admin-api + verify-credential handlers and a FAKE auth endpoint
// (test double for Supabase Auth: issues ES256 JWTs and publishes a JWKS). Never deploy this file.
import postgres from "postgres";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { handler as admin } from "../admin-api/handler.ts";
import { handler as verify } from "../verify-credential/handler.ts";

const PORT = Number(Deno.env.get("E2E_PORT") ?? 54400);
const SITE = Deno.env.get("E2E_SITE") ?? "http://127.0.0.1:8123";
const rnd = (n: number) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
const ADMIN_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", OTHER_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const USERS: Record<string, { id: string; pw: string }> = {
  "admin@example.test": { id: ADMIN_ID, pw: "correct-horse" }, "other@example.test": { id: OTHER_ID, pw: "battery-staple" },
};
const { publicKey, privateKey } = await generateKeyPair("ES256");
const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256", use: "sig" };
const ISS = `http://127.0.0.1:${PORT}/auth/v1`;
const sign = (sub: string, minutes: number) => new SignJWT({ role: "authenticated", is_anonymous: false }).setProtectedHeader({ alg: "ES256", kid: "k1" })
  .setSubject(sub).setIssuer(ISS).setAudience("authenticated").setIssuedAt().setExpirationTime(`${minutes}m`).sign(privateKey);

for (const [k, v] of Object.entries({
  CA101_DB_URL: "postgresql://postgres:postgres@127.0.0.1:54329/ca101_test", SUPABASE_URL: `http://127.0.0.1:${PORT}`, JWT_ISSUER: ISS,
  JWKS_URL: `http://127.0.0.1:${PORT}/jwks`, TOKEN_HMAC_KEY: rnd(32), IP_HMAC_KEY: rnd(32), TOKEN_ENC_KEYS: JSON.stringify({ k1: rnd(32) }),
  TOKEN_ENC_ACTIVE: "k1", ALLOWED_ORIGINS: SITE, VERIFY_ENABLED: "true", VERIFY_LINK_BASE: `${SITE}/verify/`, TRUSTED_IP_HEADER: "x-real-ip",
})) Deno.env.set(k, v);

const db = postgres("postgresql://supabase_admin@127.0.0.1:54329/ca101_test", { max: 1, onnotice: () => {} });
await db`insert into ca101_grad.admins (user_id, email) values (${ADMIN_ID}, 'admin@example.test') on conflict do nothing`;

const cors = { "Access-Control-Allow-Origin": SITE, "Access-Control-Allow-Headers": "content-type, authorization, apikey", "Access-Control-Allow-Methods": "POST, OPTIONS" };
Deno.serve({ port: PORT, hostname: "127.0.0.1" }, async (req) => {
  const u = new URL(req.url);
  if (u.pathname === "/jwks") return new Response(JSON.stringify({ keys: [jwk] }), { headers: { "content-type": "application/json" } });
  if (u.pathname === "/auth/v1/token") {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const body = await req.json();
    const grant = u.searchParams.get("grant_type");
    let user;
    if (grant === "password") { const x = USERS[body.email]; if (x && x.pw === body.password) user = x; }
    if (grant === "refresh_token") user = Object.values(USERS).find((x) => body.refresh_token === "rt-" + x.id);
    if (!user) return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400, headers: { ...cors, "content-type": "application/json" } });
    return new Response(JSON.stringify({ access_token: await sign(user.id, 10), refresh_token: "rt-" + user.id, token_type: "bearer" }), { headers: { ...cors, "content-type": "application/json" } });
  }
  if (u.pathname === "/functions/v1/admin-api") return await admin(req);
  if (u.pathname === "/functions/v1/verify-credential") return await verify(req);
  if (u.pathname === "/__reset") { await db`delete from ca101_grad.rate_limit_counters`; return new Response("ok", { headers: cors }); }
  return new Response("not found", { status: 404 });
});
console.log("e2e server ready on " + PORT);
