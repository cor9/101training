> **SUPERSEDED.** The approved implementation is documented in `docs/GRADUATE-CREDENTIALS.md`. This file is kept for history.

# CA101 Credential Verification: Backend Proposal (needs approval)

**Status:** Not implemented. `/verify` currently shows "Verification temporarily unavailable" and its form is disabled.

## Why a backend is needed
`101training.childactor101.com` is a static GitHub Pages site (CNAME, no server, no build). Static hosting cannot do rate limiting, hide records, or authenticate admins. Student records must not ship in JSON or the client bundle.

## Recommended architecture
- **Database + auth: Supabase** (Postgres with Row Level Security, Supabase Auth for admins). Credentials table is private; RLS denies all anon access.
- **Public lookup: one Edge Function** `verify-credential` (service role key stays server-side only). It accepts a code, does a constant-time lookup, and returns only the approved public fields. Not found, malformed and revoked-without-display all behave identically where possible to resist enumeration.
- **Codes:** 16+ chars from a CSPRNG (e.g. 80+ bits, Crockford base32), stored hashed (SHA-256 + server pepper). Never sequential.
- **Rate limiting:** per-IP and global limits in the Edge Function (counter table or Upstash Redis); add Cloudflare Turnstile after repeated failures.
- **Admin UI:** private, authenticated page (separate admin route, role-gated by RLS) or an existing CA101 admin if one exists (none found in this repo, so please confirm). Capabilities per spec: create, issue (requires 3 course completions + instructor approval, enforced by a DB constraint), revoke, reissue, copy link, QR, export, audit log.
- **Audit:** append-only `credential_events` table (issued / revoked / reissued, actor, timestamp).
- **Privacy:** public response limited to display name (only if `public_display_authorized`), designation, achievement date, status, program, issuer, director. Responses sent with `X-Robots-Tag: noindex` and `Cache-Control: no-store`. `/verify` stays `noindex`.

## Suggested schema
`graduates(id uuid pk, display_name, achievement_date, audition_mastery_done, character_lab_done, master_methods_done, instructor_approved, code_hash, status, public_display_authorized, headshot_path null, created_at, updated_at)` plus `credential_events`.

## Environment variables (server-side only)
`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` (Edge Function secret, never in client), `CODE_PEPPER`, `TURNSTILE_SECRET` (optional). Client gets only the public Edge Function URL.

## Decisions needed from you
1. Approve Supabase (new project) vs. an existing CA101 backend I should reuse.
2. Where the admin UI should live.
3. Whether to show a graduate's name publicly by default or only when authorized (spec says only when authorized).
4. Do you want Turnstile (adds a Cloudflare dependency)?
