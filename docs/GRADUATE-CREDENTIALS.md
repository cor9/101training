# CA101 Graduate Credentials: architecture, security, runbook

**Status:** built and tested LOCALLY. No hosted infrastructure exists. Public verification is disabled (`verify/config.js` has `enabled:false`, the Edge Function refuses to answer unless `VERIFY_ENABLED=true`, the homepage CTA is a disabled "Coming Soon" button). The admin page shows "Not configured" until `admin/config.js` is filled in.

## 1. Architecture
```
GitHub Pages (unchanged hosting)            Dedicated Supabase project (NOT created yet)
  /graduate  public info page                 Edge Function  verify-credential  (public, POST)
  /verify    fragment (#t=) -> POST  -------->   -> SET LOCAL ROLE ca101_verify -> ca101_grad.verify_attempt()
  /admin/    static UI + Auth REST   -------->   Edge Function  admin-api (Bearer JWT, POST)
                                                  -> verify JWT via JWKS -> SET LOCAL ROLE ca101_admin_api -> ca101_grad.admin_*()
                                                Postgres schema ca101_grad (private; not in the Data API)
                                                Supabase Auth (signups disabled; admins invited)
```
- **No framework or build step added.** Pages are static HTML/JS/CSS. `qrcode-generator` (MIT, vendored) draws QR codes in the browser.
- **Existing production projects are untouched and not used.** Everything lives in `supabase/` for a separate project.
- Schema is isolated: nothing in `public`, nothing exposed by the Data API/GraphQL. Tables carry no grants to anon, authenticated, service_role or the API roles; access is only through SECURITY DEFINER functions.

## 2. Credential design
- **Reference** `CA101-XXXX-XXXX-XXXX` (60 bits, Crockford base32): human-readable identifier shown on the verified page and in admin. Not secret, **cannot be used to look up** a credential.
- **Verification token**: 24 random bytes (**192 bits**, `crypto.getRandomValues`), base64url, 32 characters.
- **Stored in the DB:** `HMAC-SHA-256(TOKEN_HMAC_KEY, token)` only (32 bytes). The key lives only in Edge Function secrets, so a database leak cannot be used to test guesses or enumerate.
- **Copy/reissue links after issuance (the retrievability decision):** a hash cannot be reversed, so the token is *also* stored as **AES-256-GCM ciphertext** (`TOKEN_ENC_KEYS`, key id recorded, credential reference bound as AAD). Only the admin Edge Function can decrypt it. This makes "Copy link" work any time. Trade-off: anyone who steals **both** the database and the encryption key could recover live tokens; the HMAC digest alone never reveals them. Ciphertext is wiped on revoke and reissue. Rotate the encryption key by adding `k2`, switching `TOKEN_ENC_ACTIVE`, and reissuing as needed.
- **Links:** `https://101training.childactor101.com/verify/#t=<token>`. The fragment is never sent to servers, CDNs or analytics; the page deletes it from the address bar, then POSTs it in a JSON body. No query strings, no storage.
- **Reissue** rotates the token (reference is stable); the old link then reports "Not found". **Revoke** keeps the digest so the link reports "Revoked" (no name, date or reason). A revoked credential can be reinstated through reissue.

## 3. What the public endpoint returns
Only: `status` (verified / revoked / not_found / rate_limited / unavailable); for verified: designation, reference, credential status, achievement date, program, curriculum, issuer, program director, and `display_name` **only if** public display is authorized (and for minors, guardian authorization is documented; enforced by a database CHECK). Never: legal name, age/birthdate, contact or parent info, evaluations, headshots (not in this release), guardian notes, revocation reason.
Responses are `Cache-Control: no-store`, `X-Robots-Tag: noindex`, `Referrer-Policy: no-referrer`; `/verify` is `noindex` and has a CSP.

## 4. Security policies (summary)
| Area | Control |
|---|---|
| Admin authn | Supabase Auth email+password; **signups disabled**; min password 14; refresh rotation. TOTP MFA is available in config but not yet required by the UI (see limitations). |
| Admin authz | `ca101_grad.admins` table only. JWT is verified (ES256/RS256/EdDSA via JWKS, issuer, audience `authenticated`, not anonymous); `app_metadata`/`user_metadata` are never consulted. Re-checked inside every SQL function. Hiding the UI is not relied on. |
| DB access | Schema not exposed; RLS enabled with no policies; zero table grants; every function SECURITY DEFINER with empty `search_path`; two least-privilege roles (`ca101_verify` can only run `verify_attempt`; `ca101_admin_api` only `admin_*`). |
| Issuance rule | DB trigger: all 3 courses + instructor approval + achievement date, on insert AND on reinstatement; requirements cannot be removed while issued. |
| Privacy | `public_display_authorized` defaults false and cannot be set at creation; `is_minor` defaults true; minors need documented guardian authorization (CHECK). Verification works without ever showing a name. |
| Atomicity + audit | Issue/revoke/reissue each run in one transaction with an audit event. `credential_events` is append-only (UPDATE/DELETE/TRUNCATE blocked, even for owner) and **hash-chained**; a privileged tamperer is detected by `Verify audit log`. Events hold no tokens, digests or ciphertext. |
| Rate limiting | Atomic `INSERT ... ON CONFLICT` counters in Postgres: per-IP 10/min, 60/hr; per-IP failures 10/hr; global 300/min; global failures 200/10 min; counters expire after 2 days (purge). IPs are HMAC-hashed (never stored raw). Generic 429. |
| Enumeration | Every invalid/unknown/malformed token returns the identical `not_found` body; limits are applied before lookup. 192-bit tokens make guessing infeasible regardless. |
| Logging | Handlers log only error class + SQLSTATE; never bodies, tokens, digests, IPs or names (verified by test). |
| Browser | Admin and verify pages ship a strict CSP, `no-referrer`, no inline script/style, DOM built with `textContent`, frame-busting on admin, CSV export neutralizes formula injection, secrets never in client code. |

Honesty notes: lookup is an indexed equality match on a keyed digest. **I do not claim constant-time behavior.** The keyed HMAC means timing differences reveal nothing an attacker can exploit without the secret key.

## 5. Environment variables / secrets
Edge Function secrets (set in the dashboard or `supabase secrets set`; generate with `node scripts/generate-secrets.mjs`, which prints and stores nothing):

| Name | Purpose |
|---|---|
| `TOKEN_HMAC_KEY` | base64, >=32 bytes. Keys the stored digests. Cannot be rotated without reissuing every credential. |
| `IP_HMAC_KEY` | base64, >=32 bytes. Hashes client IPs for rate limiting. |
| `TOKEN_ENC_KEYS` / `TOKEN_ENC_ACTIVE` | JSON `{"k1":"<base64 32 bytes>"}` and the active key id. |
| `VERIFY_ENABLED` | must be exactly `true` for public verification to answer. Default off. |
| `ALLOWED_ORIGINS` | default `https://101training.childactor101.com` (add a preview origin if needed). |
| `VERIFY_LINK_BASE` | default `https://101training.childactor101.com/verify/`. |
| `TRUSTED_IP_HEADER` | default `cf-connecting-ip`; falls back to `x-real-ip` / first `x-forwarded-for`. Confirm the right header on the hosted platform. |
| `SUPABASE_URL`, `SUPABASE_DB_URL` | provided automatically by Supabase Edge Functions. |
| (local only) `CA101_DB_URL`, `JWKS_URL`, `JWT_ISSUER` | test overrides. |

Public values (safe in the repo): in `admin/config.js` the project URL, **publishable** key and functions URL; in `verify/config.js` the endpoint. **Never** the secret/service_role key.

## 6. Administrative workflow (once hosted)
1. Dashboard > Authentication: disable signups, enable email confirmations, **invite** yourself, enroll TOTP MFA.
2. SQL editor: `insert into ca101_grad.admins (user_id, email) values ('<your auth user uuid>', '<email>');`
3. Open `/admin/`, sign in. **Add graduate** (name, optional professional name, minor flag, achievement date). Display stays private.
4. Tick the three course completions and instructor approval, set the achievement date, Save.
5. **Issue credential** (button enables only when requirements are met; the database enforces it). Copy the link / download the QR (PNG or SVG).
6. To show a name: record where guardian authorization is documented, tick it, tick public display, Save.
7. Later: **Show / copy link**, **Reissue** (new link, old dies), **Revoke** (reason required), **Export** CSV (admin-only, audited), **Verify audit log**.

## 7. Deployment runbook (do NOT run until infrastructure is approved)
1. Create the dedicated project (see `docs/INFRASTRUCTURE-COST-AND-OPTIONS.md`). Use JWT signing keys (asymmetric), which new projects have by default.
2. `supabase link --project-ref <new-ref>` inside `supabase/` (never link an existing project), `supabase db push`.
3. Confirm Settings > API > Exposed schemas contains only `public`.
4. Set secrets (section 5), then `supabase functions deploy verify-credential admin-api --no-verify-jwt`.
5. Fill `admin/config.js`; keep `verify/config.js` disabled until review is complete; then set `VERIFY_ENABLED=true` and `enabled:true` together.
6. Re-run the SQL tests against the hosted DB's `ca101_grad` schema using a throwaway test admin before launch; delete test data.

## 8. Testing results (local, 2026-12-04)
Environment: Postgres 16 with a Supabase role shim (`postgres` is a non-superuser, as hosted), Deno 2.9 running the real Edge Function code, Playwright/Chromium. Run with `supabase/tests/run.sh` and `supabase/tests/run-e2e.sh`.
- **SQL: 123 assertions + tamper test, all passing.** Unauthenticated/anon/authenticated/service_role/verify-role/admin-role direct table access denied; function surface per role; unauthorized, disabled and null actors denied on every admin function; incomplete courses (each individually), missing approval, missing date blocked by both function and trigger; privacy defaults and guardian rule; issue/revoke/reissue/rotation; revoked and reissued behavior; unauthorized names never leak; public payload key allow-list; audit immutability (owner included), hash chain and tamper detection; rate limits (per-IP, failure budget, distributed/global, expiry); RLS/grant/search_path catalog checks.
- **Edge Function integration: 9 tests passing** (forged/expired/wrong-issuer/wrong-audience/alg=none/HS256/anonymous tokens rejected; non-admin and admin-claimed-in-metadata users get 403; origin/method/malformed input; full API lifecycle; fail-closed flag; identical generic responses; rate limiting over HTTP including spoofed rotating IPs; backend outage returns generic 503; captured logs contain no tokens, IPs, digests or names).
- **Browser E2E: 34 checks passing** (admin login incl. non-admin and wrong password, issue gating, guardian rule surfaced, QR PNG/SVG, copy link, link retrievable later, fragment stripped from the URL, token only in POST body and never in storage/URLs, name hidden then shown after authorization, revoke/reissue, CSV export, audit check, shipped config shows "unavailable"/"Not configured").
- **Not tested / limitations of testing:** real Supabase Auth (a fake auth endpoint issues ES256 JWTs for the tests), the hosted Data API/PostgREST/GraphQL exposure (no PostgREST locally; isolation is proven at the privilege level and by `config.toml`), hosted Edge Function platform logs (documented behavior: request path and status, not bodies), real proxy/IP headers, load, mobile layout of the admin page, formal accessibility audit.

## 9. Remaining limitations
- No infrastructure yet; verification and admin are inert until you approve and I deploy.
- Admin MFA is not enforced by the UI yet (configure TOTP in the dashboard; a follow-up can require `aal2`).
- Global failure limit (200 misses/10 min) is a deliberate trade-off: a distributed attacker could temporarily pause verification for everyone. Tokens are unguessable, so this is availability protection, not secrecy.
- Fixed-window counters allow up to 2x bursts at a window boundary.
- Retrievable links trade a little secrecy (DB + encryption key compromise) for usability; see section 2.
- GitHub Pages cannot send HTTP security headers; CSP is delivered via meta (no `frame-ancestors`), so the admin page uses JS frame-busting.
- Headshots are not part of this release (column reserved only).
- `corey.jpg` is still missing from the repo root for the existing homepage (the new pages use `assets/corey.jpg`).

## 10. Actions needed from you
1. Decide the backend: dedicated Pro-org project (~$10/month) or a new Free org (see cost doc). Approve before I create anything.
2. Existing-project security report: decide on the RLS remediation for the three tables (`docs/SECURITY-REPORT-EXISTING-SUPABASE-PROJECTS.md`).
3. After a project exists: invite yourself as the admin user, tell me the Auth user id, and review before `VERIFY_ENABLED=true`.
