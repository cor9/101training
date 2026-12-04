# Security report: tables with Row Level Security disabled (existing CA101 Supabase projects)

Scope: Child Actor 101 Supabase organization, three projects. Method: read-only catalog queries (pg_class, pg_policies, information_schema grants, pg_publication_tables, pg_proc, pg_default_acl, pg_db_role_setting) plus the Supabase security advisor. **No table rows were read. Nothing was modified.** Findings as of 2026-12-04.

The Supabase Data API exposes the `public` schema by default (no per-role `pgrst.*` overrides were found on either project). Whether a table is reachable with the public anon key depends on **both** RLS and table privileges.

## Summary

| # | Project | Schema.Table | RLS | anon / authenticated privileges | Rows | Reachable with the public anon key today? | Severity |
|---|---|---|---|---|---|---|---|
| 1 | prep101 (`eokqyijxubrmompozguh`) | public.methodology_chunks | OFF | **ALL (select, insert, update, delete, truncate, trigger, references) for both** | 0 | **Yes: read, write and TRUNCATE** | High (latent data exposure, live write exposure) |
| 2 | pages101-web (`gouasbcszvehhqybevsc`) | public.p101_opencall_intro_requests | OFF | **None** (service_role only) | 166 | No (blocked only by missing grants) | Medium (fragile; PII columns) |
| 3 | pages101-web | public.p101_opencall_rep_favorites | OFF | **None** (service_role only) | 127 | No (blocked only by missing grants) | Low-Medium (fragile) |

## 1. prep101: public.methodology_chunks

- **Columns:** id, content (text), embedding (vector), source_file, chunk_index, created_at. No comment on the table.
- **API exposure:** `public` schema exposed; RLS off; `anon`, `authenticated` and `service_role` each hold every table privilege. Not in the Realtime publication.
- **Related function:** `public.match_methodology_chunks` is **SECURITY INVOKER**, owned by postgres, and EXECUTE is granted to anon, authenticated, service_role and PUBLIC. It is the vector-search entry point, so it is callable by anyone with the anon key.
- **Potential exposure:** The table currently has 0 rows, so nothing is leaking today. But (a) anyone with the anon key can INSERT/UPDATE/DELETE/TRUNCATE (content poisoning if this feeds an AI/RAG feature, storage and cost abuse) and (b) the moment the table is populated, its proprietary methodology text and embeddings are readable by anyone, including through the RPC.
- **Recommended remediation (needs your decision, do not apply blindly):**
  1. Find out whether the Prep101 app reads this table or calls `match_methodology_chunks` from the browser with the anon/authenticated key.
  2. If server-side only (service role / Edge Function): `alter table public.methodology_chunks enable row level security;` and `revoke all on public.methodology_chunks from anon, authenticated;` and `revoke execute on function public.match_methodology_chunks(...) from public, anon, authenticated;` (use the exact signature). No policies needed; service_role bypasses RLS.
  3. If the browser must search it: enable RLS, add a `select`-only policy `to authenticated`, revoke write privileges from anon/authenticated, and make the RPC SECURITY DEFINER with a pinned `search_path` or keep it INVOKER with the policy.
  - **Breakage warning:** enabling RLS with no policy will make the INVOKER function return zero rows for anon/authenticated callers. Because the table is empty today, this would be invisible until it is populated.

## 2 and 3. pages101-web: p101_opencall_intro_requests and p101_opencall_rep_favorites

- **p101_opencall_intro_requests columns:** id, event_id, invite_id, application_id, status, requested_at, guardian_email_sent_at, rep_email_sent_at, failed_at, failure_code, **requester_name, requester_email, requester_role, requester_message, requester_agency**, contact_revealed_at. Contains personal data about industry requesters and ties to applications (the `guardian_email_sent_at` column suggests a guardian is emailed, so records likely relate to minors). FKs to events, rep invites and applications.
- **p101_opencall_rep_favorites columns:** id, invite_id, event_id, application_id, created_at. No direct contact data, but it reveals which applicants specific reps favorited (commercially sensitive).
- **API exposure and grants:** `public` is exposed and RLS is off, **but `anon` and `authenticated` hold no privileges at all on either table** (has_table_privilege is false for SELECT/INSERT/UPDATE/DELETE, no column-level grants, no PUBLIC grant). Only `service_role` has privileges (plus owner `postgres`). No other grantees exist. No triggers, no functions reference the tables, and neither is in a Realtime publication.
- **Why this is still a finding:** the protection is accidental and fragile. The project's default ACLs for `public` grant ALL on new tables to anon/authenticated, so these two tables were evidently locked down by explicit REVOKEs. Re-creating the tables, a migration reset, a restore, or a single `GRANT ... TO anon` instantly exposes every row (including requester names and emails) to the public anon key. The Supabase advisor correctly rates it critical.
- **Recommended remediation (low risk):** `alter table public.p101_opencall_intro_requests enable row level security;` and the same for `p101_opencall_rep_favorites`. Because anon/authenticated currently have no privileges and no function touches these tables, enabling RLS with no policies cannot change behavior for any currently-working access path (service_role and owner bypass RLS). Optionally also `revoke all ... from anon, authenticated` and set default privileges for future tables. Confirm first that no custom login role other than postgres/service_role is used by the app (none holds grants, so none could be working today).

## Also noticed (outside the requested scope)
- CA101directory has `backup_listings_plan_20261202` with RLS on and no policies (service-role only), which is the correct pattern; consider dropping the snapshot when no longer needed.
- Tables in the three projects with RLS ON were not audited for policy quality; a separate policy review is advisable, especially for tables holding minors' data (pages101-web OpenCall applications, access logs, survey data).

## What I did not do
No RLS, grant or policy was changed in any live project. All queries were read-only catalog reads.
