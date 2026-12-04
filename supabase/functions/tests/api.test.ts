// Integration tests: real Edge Function handlers against the local Postgres built from the migrations.
// Auth uses a locally generated ES256 key + JWKS server so the REAL JWT verification path is exercised.
import postgres from "postgres";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { handler as adminHandler } from "../admin-api/handler.ts";
import { handler as verifyHandler } from "../verify-credential/handler.ts";
import { closeDb } from "../_shared/db.ts";

const ORIGIN = "https://101training.childactor101.com";
const ISS = "https://local.test/auth/v1";
const ADMIN_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const OTHER_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const DISABLED_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const rnd = (n: number) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
const encKey = rnd(32);
const DB = "postgresql://postgres:postgres@127.0.0.1:54329/ca101_test";
const SUPER = "postgresql://supabase_admin@127.0.0.1:54329/ca101_test";

function assert(c: unknown, msg: string): asserts c { if (!c) throw new Error("FAIL: " + msg); }
const canon = (v: unknown): string => JSON.stringify(v, (_k, x) => x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([p], [q]) => p < q ? -1 : 1)) : x);
function eq<T>(a: T, b: T, msg: string) { if (canon(a) !== canon(b)) throw new Error(`FAIL: ${msg}\n  got ${JSON.stringify(a)}\n  want ${JSON.stringify(b)}`); }

// ---- capture everything the functions log ----
const logs: string[] = [];
for (const k of ["log", "info", "warn", "error", "debug"] as const) {
  // deno-lint-ignore no-explicit-any
  (console as any)[k] = (...a: unknown[]) => { logs.push(a.map((x) => typeof x === "string" ? x : JSON.stringify(x)).join(" ")); };
}

// ---- JWKS server + token minting ----
const { publicKey, privateKey } = await generateKeyPair("ES256");
const other = await generateKeyPair("ES256");
const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256", use: "sig" };
const jwksServer = Deno.serve({ port: 0, onListen: () => {} }, () => new Response(JSON.stringify({ keys: [jwk] }), { headers: { "content-type": "application/json" } }));
const jwksUrl = `http://127.0.0.1:${(jwksServer.addr as Deno.NetAddr).port}/jwks`;

function setEnv(extra: Record<string, string> = {}) {
  const base: Record<string, string> = {
    CA101_DB_URL: DB, SUPABASE_URL: "https://local.test", JWKS_URL: jwksUrl, JWT_ISSUER: ISS,
    TOKEN_HMAC_KEY: rnd(32), IP_HMAC_KEY: rnd(32),
    TOKEN_ENC_KEYS: JSON.stringify({ k1: encKey }), TOKEN_ENC_ACTIVE: "k1",
    ALLOWED_ORIGINS: ORIGIN, VERIFY_ENABLED: "true", TRUSTED_IP_HEADER: "cf-connecting-ip",
    VERIFY_LINK_BASE: ORIGIN + "/verify/",
  };
  for (const [k, v] of Object.entries({ ...base, ...extra })) Deno.env.set(k, v);
}
setEnv();

async function jwt(sub: string, opts: { key?: Awaited<ReturnType<typeof generateKeyPair>>["privateKey"]; iss?: string; aud?: string; exp?: string; role?: string; anon?: boolean; extra?: Record<string, unknown> } = {}) {
  return await new SignJWT({ role: opts.role ?? "authenticated", is_anonymous: opts.anon ?? false, ...(opts.extra ?? {}) })
    .setProtectedHeader({ alg: "ES256", kid: "k1" }).setSubject(sub).setIssuer(opts.iss ?? ISS)
    .setAudience(opts.aud ?? "authenticated").setIssuedAt().setExpirationTime(opts.exp ?? "10m").sign(opts.key ?? privateKey);
}
const admin = postgres(SUPER, { max: 1, onnotice: () => {} });
async function api(token: string | null, body: unknown, headers: Record<string, string> = {}) {
  const h: Record<string, string> = { "content-type": "application/json", origin: ORIGIN, ...headers };
  if (token) h.authorization = `Bearer ${token}`;
  const res = await adminHandler(new Request("https://f.test/admin-api", { method: "POST", headers: h, body: JSON.stringify(body) }));
  return { status: res.status, body: await res.json(), headers: res.headers };
}
let ipCounter = 0;
async function verify(token: unknown, ip?: string, raw?: string) {
  const res = await verifyHandler(new Request("https://f.test/verify-credential", {
    method: "POST", headers: { "content-type": "application/json", origin: ORIGIN, "cf-connecting-ip": ip ?? `203.0.113.${(++ipCounter % 250) + 1}` },
    body: raw ?? JSON.stringify({ token }),
  }));
  return { status: res.status, body: await res.json(), headers: res.headers };
}
const clearCounters = () => admin`delete from ca101_grad.rate_limit_counters`;
const tokenFromLink = (l: string) => new URL(l).hash.replace("#t=", "");

await admin`truncate ca101_grad.admins`.catch(() => {});
await admin`insert into ca101_grad.admins (user_id, email) values (${ADMIN_ID}, 'admin@example.test')`;
await admin`insert into ca101_grad.admins (user_id, email, is_active) values (${DISABLED_ID}, 'off@example.test', false)`;

const issuedTokens: string[] = [];

Deno.test("admin auth: rejects missing/invalid/forged tokens", async () => {
  eq((await api(null, { action: "list" })).status, 401, "no token");
  eq((await api("garbage.garbage.garbage-garbage-garbage", { action: "list" })).status, 401, "garbage token");
  eq((await api(await jwt(ADMIN_ID, { key: other.privateKey }), { action: "list" })).status, 401, "token signed by a different key");
  eq((await api(await jwt(ADMIN_ID, { exp: "-1m" }), { action: "list" })).status, 401, "expired token");
  eq((await api(await jwt(ADMIN_ID, { iss: "https://evil.test/auth/v1" }), { action: "list" })).status, 401, "wrong issuer");
  eq((await api(await jwt(ADMIN_ID, { aud: "anon" }), { action: "list" })).status, 401, "wrong audience");
  eq((await api(await jwt(ADMIN_ID, { role: "anon" }), { action: "list" })).status, 401, "anon role");
  eq((await api(await jwt(ADMIN_ID, { anon: true }), { action: "list" })).status, 401, "anonymous sign-in");
  // alg=none and HS256 tokens signed with a guessed secret
  const none = btoa(JSON.stringify({ alg: "none", typ: "JWT" })).replace(/=/g, "") + "." + btoa(JSON.stringify({ sub: ADMIN_ID, iss: ISS, aud: "authenticated", role: "authenticated", exp: 9999999999 })).replace(/=/g, "") + ".";
  eq((await api(none, { action: "list" })).status, 401, "alg=none token");
  const hs = await new SignJWT({ role: "authenticated" }).setProtectedHeader({ alg: "HS256" }).setSubject(ADMIN_ID).setIssuer(ISS).setAudience("authenticated").setExpirationTime("10m").sign(new TextEncoder().encode("super-secret-guess-super-secret-guess"));
  eq((await api(hs, { action: "list" })).status, 401, "HS256 token");
});

Deno.test("admin authz: valid users who are not administrators are denied (metadata is never trusted)", async () => {
  eq((await api(await jwt(OTHER_ID), { action: "list" })).status, 403, "authenticated non-admin");
  eq((await api(await jwt(OTHER_ID, { extra: { app_metadata: { admin: true, role: "admin" }, user_metadata: { is_admin: true, role: "admin" }, role_admin: true } }), { action: "list" })).status, 403, "admin claims in metadata ignored");
  eq((await api(await jwt(DISABLED_ID), { action: "list" })).status, 403, "deactivated admin");
  for (const action of ["export", "history", "verify_audit", "whoami"]) {
    eq((await api(await jwt(OTHER_ID), { action })).status, 403, `non-admin denied: ${action}`);
  }
  eq((await api(await jwt(OTHER_ID), { action: "create", internal_name: "Hacker" })).status, 403, "non-admin cannot create");
});

Deno.test("admin transport: origin, method, malformed input", async () => {
  const t = await jwt(ADMIN_ID);
  eq((await api(t, { action: "list" }, { origin: "https://evil.example" })).status, 403, "foreign origin rejected");
  eq((await adminHandler(new Request("https://f.test/admin-api", { method: "GET" }))).status, 405, "GET rejected");
  const pre = await adminHandler(new Request("https://f.test/admin-api", { method: "OPTIONS", headers: { origin: ORIGIN } }));
  eq(pre.status, 204, "preflight allowed for site origin");
  eq(pre.headers.get("access-control-allow-origin"), ORIGIN, "CORS echoes only the allowed origin");
  const bad = await adminHandler(new Request("https://f.test/admin-api", { method: "OPTIONS", headers: { origin: "https://evil.example" } }));
  eq(bad.status, 403, "preflight denied for foreign origin");
  eq((await api(t, { action: "nonsense" })).status, 400, "unknown action");
  eq((await api(t, { action: "get", id: "not-a-uuid" })).status, 400, "invalid id");
  eq((await api(t, { action: "update", id: ADMIN_ID, patch: [] })).status, 400, "patch must be an object");
});

Deno.test("admin lifecycle through the API (create, requirements, issue, link, revoke, reissue, history, export)", async () => {
  const t = await jwt(ADMIN_ID);
  assert((await api(t, { action: "whoami" })).body.admin === true, "whoami");

  const created = await api(t, { action: "create", internal_name: "Legal Api Name", public_display_name: "Stage Api", is_minor: true, achievement_date: "2026-08-15" });
  eq(created.status, 201, "create");
  eq(created.body.public_display_authorized, false, "private by default");
  const id = created.body.id as string;

  // incomplete requirements
  eq((await api(t, { action: "issue", id })).status, 422, "issue blocked: nothing complete");
  eq((await api(t, { action: "update", id, patch: { audition_mastery_complete: true, character_lab_complete: true, master_methods_complete: true } })).status, 200, "courses marked complete");
  eq((await api(t, { action: "issue", id })).status, 422, "issue blocked: instructor approval missing");
  eq((await api(t, { action: "update", id, patch: { public_display_authorized: true } })).status, 400, "minor display authorization needs guardian documentation");
  eq((await api(t, { action: "update", id, patch: { instructor_approved: true, is_admin: true } })).status, 400, "non-whitelisted field rejected");
  { const ap = await api(t, { action: "update", id, patch: { instructor_approved: true } }); eq(ap.status, 200, "approve " + JSON.stringify(ap.body)); }

  const issued = await api(t, { action: "issue", id });
  eq(issued.status, 201, "issue");
  assert(/^CA101-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/.test(issued.body.reference), "reference format");
  assert(issued.body.link.startsWith(ORIGIN + "/verify/#t="), "link uses a URL fragment, not a query string");
  assert(!issued.body.link.includes("?"), "no query string in link");
  const tok1 = tokenFromLink(issued.body.link);
  assert(/^[A-Za-z0-9_-]{32}$/.test(tok1), "token is 192-bit base64url");
  issuedTokens.push(tok1);
  eq((await api(t, { action: "issue", id })).status, 409, "cannot issue twice");

  // public verification: private by default (no name)
  const v1 = await verify(tok1);
  eq(v1.status, 200, "verify ok");
  eq(v1.body.status, "verified", "verified");
  eq(v1.body.display_name, null, "no name without authorization");
  assert(!JSON.stringify(v1.body).includes("Legal Api Name") && !JSON.stringify(v1.body).includes("Stage Api"), "no names in payload");
  eq(v1.headers.get("cache-control"), "no-store, no-cache, max-age=0", "no-store");
  assert((v1.headers.get("x-robots-tag") ?? "").includes("noindex"), "noindex header");

  // token is not stored in plaintext anywhere
  const dump = JSON.stringify(await admin`select encode(digest,'hex') d, encode(enc_token,'escape') e, encode(enc_token,'base64') b from ca101_grad.credential_tokens`);
  assert(!dump.includes(tok1), "raw token not present in credential_tokens");
  const evDump = JSON.stringify(await admin`select details from ca101_grad.credential_events`);
  assert(!evDump.includes(tok1), "raw token not present in audit events");

  // guardian documentation -> authorized display
  eq((await api(t, { action: "update", id, patch: { guardian_authorization_documented: true, guardian_authorization_note: "Release on file 2026-08-10", public_display_authorized: true } })).status, 200, "authorize display");
  eq((await verify(tok1)).body.display_name, "Stage Api", "professional name now shown");

  // copy-link after issuance works
  const gl = await api(t, { action: "get_link", id });
  eq(gl.status, 200, "get_link");
  eq(gl.body.link, issued.body.link, "re-copied link identical to issued link");

  // revoke
  eq((await api(t, { action: "revoke", id, reason: "" })).status, 400, "revoke needs reason");
  eq((await api(t, { action: "revoke", id, reason: "Test revocation" })).status, 200, "revoke");
  eq((await verify(tok1)).body, { status: "revoked", designation: "CA101 Certified Graduate", issuer: "Child Actor 101" }, "revoked payload is minimal");
  eq((await api(t, { action: "get_link", id })).status, 409, "no link for revoked credential");

  // reissue
  const re = await api(t, { action: "reissue", id, reason: "Reinstated (test)" });
  eq(re.status, 200, "reissue");
  const tok2 = tokenFromLink(re.body.link);
  issuedTokens.push(tok2);
  assert(tok2 !== tok1, "reissue rotates the token");
  eq(re.body.reference, issued.body.reference, "reference stable");
  eq((await verify(tok1)).body, { status: "not_found" }, "old link dead after reissue");
  eq((await verify(tok2)).body.status, "verified", "new link works");
  eq((await api(t, { action: "get_link", id })).body.link, re.body.link, "get_link returns the reissued link");

  const hist = await api(t, { action: "history", id });
  const actions = (hist.body.events as { action: string }[]).map((e) => e.action);
  for (const a of ["graduate_created", "instructor_approval_changed", "credential_issued", "public_display_changed", "credential_link_viewed", "credential_revoked", "credential_reissued"]) {
    assert(actions.includes(a), "history has " + a);
  }
  const exp = await api(t, { action: "export" });
  eq(exp.status, 200, "export");
  assert(exp.body.records.length >= 1 && !JSON.stringify(exp.body).includes(tok2), "export has records but no tokens");
  eq((await api(t, { action: "verify_audit" })).body.ok, true, "audit chain intact");
  assert((await admin`select count(*)::int c from ca101_grad.credential_events where action = 'records_exported'`)[0].c >= 1, "export is audited");
});

Deno.test("public verification: fail-closed flag, generic responses, no oracle", async () => {
  await clearCounters();
  setEnv({ VERIFY_ENABLED: "false" });
  const off = await verify(issuedTokens[issuedTokens.length - 1]);
  eq(off.status, 503, "disabled by default flag");
  eq(off.body, { status: "unavailable" }, "disabled body gives nothing away, even for a valid token");
  Deno.env.delete("VERIFY_ENABLED");
  eq((await verify("x")).status, 503, "unset flag => disabled");
  setEnv();

  eq((await verifyHandler(new Request("https://f.test/v?token=abc", { method: "GET" }))).status, 405, "GET (query-string tokens) rejected");
  eq((await verifyHandler(new Request("https://f.test/v", { method: "POST", headers: { origin: "https://evil.example" }, body: "{}" }))).status, 403, "foreign origin rejected");

  const generic = { status: "not_found" };
  const bodies = [
    (await verify(rnd(24).replace(/[+/=]/g, "a"))).body, (await verify("")).body, (await verify(12345)).body,
    (await verify(null)).body, (await verify(undefined, undefined, "not json")).body, (await verify("A".repeat(5000))).body,
    (await verify("'; drop table ca101_grad.graduates; --")).body, (await verify((issuedTokens[0] ?? "A".repeat(32)).slice(0, 31) + "x")).body,
  ];
  for (const b of bodies) eq(b, generic, "every invalid lookup returns the identical generic body");
  const big = await verifyHandler(new Request("https://f.test/v", { method: "POST", headers: { origin: ORIGIN }, body: "x".repeat(50_000) }));
  eq(big.status, 400, "oversized body rejected");
});

Deno.test("rate limiting through HTTP: per-IP and distributed (spoofed IP) attempts", async () => {
  await clearCounters();
  let limited = 0, first = 0;
  for (let i = 1; i <= 30; i++) {
    const r = await verify("miss" + i, "198.51.100.7");
    if (r.status === 429) { limited++; if (!first) first = i; eq(r.body, { status: "rate_limited" }, "429 body generic"); }
  }
  assert(limited > 0 && first >= 11, `per-IP limiter engaged (first at ${first})`);
  assert((await verify("miss", "198.51.100.8")).status !== 429, "other IP not limited");

  await clearCounters();
  let distLimited = 0;
  for (let i = 0; i < 450; i++) { if ((await verify("d" + i, `10.${i % 250}.${Math.floor(i / 250)}.9`)).status === 429) distLimited++; }
  assert(distLimited > 0, `global limiter stops rotating-IP attack (${distLimited}/450 limited)`);
  const rows = await admin`select bucket from ca101_grad.rate_limit_counters`;
  assert(!rows.some((r) => /\d+\.\d+\.\d+\.\d+/.test(r.bucket)), "no raw IP addresses stored in counters");
  await clearCounters();
});

Deno.test("verify endpoint survives backend failure without leaking", async () => {
  await closeDb();
  setEnv({ CA101_DB_URL: "postgresql://postgres:wrong@127.0.0.1:1/none" });
  const r = await verify(issuedTokens[issuedTokens.length - 1]);
  eq(r.status, 503, "backend down => unavailable");
  eq(r.body, { status: "unavailable" }, "generic unavailable body");
  await closeDb();
  setEnv();
});

Deno.test("logs never contain tokens, digests, IPs or student names", () => {
  const all = logs.join("\n");
  for (const t of issuedTokens) assert(!all.includes(t), "no issued token appears in logs");
  assert(!/Legal Api Name|Stage Api/.test(all), "no student names in logs");
  assert(!/203\.0\.113\.|198\.51\.100\./.test(all), "no client IPs in logs");
  assert(!/(?:[0-9a-f]{64})/.test(all), "no digests/hex secrets in logs");
});

Deno.test({ name: "cleanup", sanitizeResources: false, sanitizeOps: false, fn: async () => { await closeDb(); await admin.end(); await jwksServer.shutdown(); } });
