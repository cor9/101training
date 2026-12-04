-- Database security & behaviour tests. Run via supabase/tests/run.sh. Any FAIL aborts with a non-zero exit.
\set ON_ERROR_STOP on
\set QUIET on
set client_min_messages = notice;
drop schema if exists t cascade;
create schema t;
grant usage on schema t to public;

create function t.ok(cond boolean, msg text) returns void language plpgsql as $$
begin
  if cond is distinct from true then raise exception 'FAIL: %', msg; end if;
  raise notice 'PASS: %', msg;
end $$;

-- run stmt as role; expect an error with sqlstate in expected list
create function t.denied_as(r text, stmt text, msg text) returns void language plpgsql as $$
declare st text;
begin
  begin
    execute format('set local role %I', r);
    execute stmt;
    reset role;
    raise exception 'FAIL: % (statement succeeded as %)', msg, r;
  exception when others then
    st := sqlstate;
    reset role;
    if sqlstate = 'P0001' and sqlerrm like 'FAIL:%' then raise; end if;
  end;
  if st not in ('42501', '42883') then raise exception 'FAIL: % (unexpected sqlstate %)', msg, st; end if;
  raise notice 'PASS: %', msg;
end $$;

-- expect an error with the given sqlstate
create function t.raises(stmt text, expected text, msg text) returns void language plpgsql as $$
declare st text;
begin
  begin
    execute stmt;
  exception when others then st := sqlstate;
  end;
  if st is distinct from expected then raise exception 'FAIL: % (got sqlstate %, wanted %)', msg, coalesce(st, 'none'), expected; end if;
  raise notice 'PASS: %', msg;
end $$;

create function t.digest(label text) returns bytea language sql as $$ select sha256(convert_to('tok:' || label, 'UTF8')) $$;

insert into ca101_grad.admins (user_id, email) values ('00000000-0000-4000-8000-0000000000aa', 'admin@example.test');
insert into ca101_grad.admins (user_id, email, is_active) values ('00000000-0000-4000-8000-0000000000bb', 'disabled@example.test', false);

-- ======================= 1. Direct access is denied for every non-owner role =======================
do $$
declare r text; tbl text;
begin
  foreach r in array array['anon', 'authenticated', 'service_role', 'ca101_verify', 'ca101_admin_api'] loop
    foreach tbl in array array['admins', 'graduates', 'credentials', 'credential_tokens', 'credential_events', 'rate_limit_counters'] loop
      perform t.denied_as(r, format('select * from ca101_grad.%I', tbl), format('%s cannot SELECT %s', r, tbl));
    end loop;
    perform t.denied_as(r, 'insert into ca101_grad.admins (user_id) values (gen_random_uuid())', r || ' cannot INSERT into admins (no self-promotion)');
    perform t.denied_as(r, 'delete from ca101_grad.credential_events', r || ' cannot DELETE audit events');
  end loop;
end $$;

-- ======================= 2. Function surface is role-restricted =======================
do $$
begin
  perform t.denied_as('anon', 'select ca101_grad.verify_attempt(''x'', ''\x00''::bytea)', 'anon cannot call verify_attempt directly');
  perform t.denied_as('authenticated', 'select ca101_grad.verify_attempt(''x'', ''\x00''::bytea)', 'authenticated cannot call verify_attempt directly');
  perform t.denied_as('anon', 'select ca101_grad.admin_list_graduates(''00000000-0000-4000-8000-0000000000aa'')', 'anon cannot call admin_list_graduates');
  perform t.denied_as('authenticated', 'select ca101_grad.admin_list_graduates(''00000000-0000-4000-8000-0000000000aa'')', 'authenticated cannot call admin_list_graduates');
  perform t.denied_as('service_role', 'select ca101_grad.admin_export(''00000000-0000-4000-8000-0000000000aa'')', 'service_role cannot call admin_export');
  perform t.denied_as('ca101_verify', 'select ca101_grad.admin_list_graduates(''00000000-0000-4000-8000-0000000000aa'')', 'verify role cannot call admin functions even with a valid admin id');
  perform t.denied_as('ca101_admin_api', 'select ca101_grad.verify_attempt(''x'', ''\x00''::bytea)', 'admin role cannot call verify_attempt');
  perform t.denied_as('ca101_verify', 'select ca101_grad.rl_hit(''x'', 60)', 'verify role cannot call rate-limit internals directly');
  perform t.denied_as('ca101_admin_api', 'select ca101_grad.log_event(null, ''credential_issued'', null, null, ''{}'')', 'admin role cannot forge audit events directly');
  perform t.denied_as('ca101_admin_api', 'select ca101_grad.assert_admin(''00000000-0000-4000-8000-0000000000aa'')', 'admin role cannot call internal helpers');
end $$;

-- ======================= 3. Authorization inside admin functions =======================
do $$
declare fn text; actor uuid;
begin
  foreach actor in array array['11111111-1111-4111-8111-111111111111'::uuid, '00000000-0000-4000-8000-0000000000bb'::uuid, null] loop
    set local role ca101_admin_api;
    perform t.raises(format('select ca101_grad.admin_list_graduates(%L)', actor), '42501', 'non-admin / disabled admin / null actor denied: list (' || coalesce(actor::text, 'null') || ')');
    perform t.raises(format('select ca101_grad.admin_create_graduate(%L, ''X'', null, true, null)', actor), '42501', 'non-admin denied: create (' || coalesce(actor::text, 'null') || ')');
    perform t.raises(format('select ca101_grad.admin_export(%L)', actor), '42501', 'non-admin denied: export (' || coalesce(actor::text, 'null') || ')');
    perform t.raises(format('select ca101_grad.admin_history(%L, null, 10)', actor), '42501', 'non-admin denied: history (' || coalesce(actor::text, 'null') || ')');
    perform t.raises(format('select ca101_grad.admin_issue_credential(%L, gen_random_uuid(), ''CA101-AAAA-BBBB-CCCC'', t.digest(''x''), null, null)', actor), '42501', 'non-admin denied: issue (' || coalesce(actor::text, 'null') || ')');
    reset role;
  end loop;
end $$;

-- ======================= 4. Privacy defaults and constraints =======================
do $$
declare a uuid := '00000000-0000-4000-8000-0000000000aa'; g jsonb; gid uuid;
begin
  set local role ca101_admin_api;
  g := ca101_grad.admin_create_graduate(a, 'Legal Test Name', 'Test Stage Name', true, '2026-06-01');
  reset role;
  gid := (g->>'id')::uuid;
  perform t.ok((g->>'public_display_authorized')::boolean = false, 'new graduates default to public display NOT authorized');
  perform t.ok((g->>'is_minor')::boolean = true, 'new graduates default to minor (strictest handling)');
  set local role ca101_admin_api;
  perform t.raises(format('select ca101_grad.admin_update_graduate(%L, %L, ''{"public_display_authorized": true}'')', a, gid), '23514', 'cannot authorize public display for a minor without documented guardian authorization');
  perform t.raises(format('select ca101_grad.admin_update_graduate(%L, %L, ''{"guardian_authorization_documented": true}'')', a, gid), '23514', 'guardian authorization requires a documentation reference note');
  perform t.raises(format('select ca101_grad.admin_update_graduate(%L, %L, ''{"public_display_name": null, "is_minor": false, "public_display_authorized": true}'')', a, gid), '23514', 'public display requires a display name');
  perform t.raises(format('select ca101_grad.admin_update_graduate(%L, %L, ''{"internal_name": "x", "role": "admin"}'')', a, gid), 'CA400', 'unknown/non-editable fields are rejected');
  perform t.raises(format('select ca101_grad.admin_update_graduate(%L, %L, ''{"achievement_date": "not-a-date"}'')', a, gid), '22007', 'invalid dates are rejected');
  reset role;
end $$;

-- ======================= 5. Issuance requirements (function AND database trigger) =======================
do $$
declare a uuid := '00000000-0000-4000-8000-0000000000aa'; gid uuid; g jsonb; i int; patch text;
begin
  set local role ca101_admin_api;
  g := ca101_grad.admin_create_graduate(a, 'Incomplete Person', 'Incomplete P.', true, null);
  gid := (g->>'id')::uuid;
  perform t.raises(format('select ca101_grad.admin_issue_credential(%L, %L, ''CA101-AAAA-BBBB-CCCC'', t.digest(''i1''), null, null)', a, gid), 'CA422', 'issue refused: no achievement date');
  perform ca101_grad.admin_update_graduate(a, gid, '{"achievement_date":"2026-06-01"}');
  perform t.raises(format('select ca101_grad.admin_issue_credential(%L, %L, ''CA101-AAAA-BBBB-CCCC'', t.digest(''i1''), null, null)', a, gid), 'CA422', 'issue refused: no courses, no approval');
  -- each single missing requirement blocks issuance
  foreach patch in array array[
    '{"audition_mastery_complete":false,"character_lab_complete":true,"master_methods_complete":true,"instructor_approved":true}',
    '{"audition_mastery_complete":true,"character_lab_complete":false,"master_methods_complete":true,"instructor_approved":true}',
    '{"audition_mastery_complete":true,"character_lab_complete":true,"master_methods_complete":false,"instructor_approved":true}',
    '{"audition_mastery_complete":true,"character_lab_complete":true,"master_methods_complete":true,"instructor_approved":false}'] loop
    perform ca101_grad.admin_update_graduate(a, gid, patch::jsonb);
    perform t.raises(format('select ca101_grad.admin_issue_credential(%L, %L, ''CA101-AAAA-BBBB-CCCC'', t.digest(''i1''), null, null)', a, gid), 'CA422', 'issue refused for ' || patch);
  end loop;
  reset role;
  -- the DATABASE enforces it even if the function is bypassed (owner-level direct insert)
  perform t.raises(format('insert into ca101_grad.credentials (graduate_id, reference, status, achievement_date, issued_by) values (%L, ''CA101-DDDD-EEEE-FFFF'', ''issued'', ''2026-06-01'', %L)', gid, a), 'CA422', 'trigger blocks direct credential insert when requirements are unmet');
  perform t.ok(not exists (select 1 from ca101_grad.credentials where graduate_id = gid), 'no credential row exists after failed issuance (atomic)');
  perform t.ok(not exists (select 1 from ca101_grad.credential_events where graduate_id = gid and action = 'credential_issued'), 'no issuance audit event after failed issuance');
end $$;

-- ======================= 6. Full lifecycle: issue / verify / revoke / reissue =======================
do $$
declare a uuid := '00000000-0000-4000-8000-0000000000aa'; gid uuid; g jsonb; r jsonb; v jsonb; blob jsonb;
begin
  set local role ca101_admin_api;
  g := ca101_grad.admin_create_graduate(a, 'Legal Lifecycle Name', 'Stage Lifecycle', true, '2026-07-04');
  gid := (g->>'id')::uuid;
  perform ca101_grad.admin_update_graduate(a, gid, '{"audition_mastery_complete":true,"character_lab_complete":true,"master_methods_complete":true,"instructor_approved":true}');
  r := ca101_grad.admin_issue_credential(a, gid, 'CA101-7K4Q-X9MD-2WBT', t.digest('life1'), '\xdeadbeef', 'k1');
  reset role;
  perform t.ok(r->>'reference' = 'CA101-7K4Q-X9MD-2WBT', 'credential issued with human-readable reference');

  set local role ca101_verify;
  v := ca101_grad.verify_attempt('iphash-life-1', t.digest('life1'));
  reset role;
  perform t.ok(v->>'status' = 'verified', 'valid token verifies');
  perform t.ok(v->>'display_name' is null, 'name is NOT shown when public display is not authorized');
  perform t.ok(v->>'reference' = 'CA101-7K4Q-X9MD-2WBT' and v->>'achievement_date' = '2026-07-04' and v->>'credential_status' = 'Verified', 'verified result has reference, date and status');
  perform t.ok((select array_agg(k order by k) from jsonb_object_keys(v) k) = array['achievement_date','credential_status','curriculum','designation','display_name','issuer','program','program_director','reference','status'], 'public payload contains ONLY approved keys');
  perform t.ok(v::text not like '%Legal Lifecycle%' and v::text not like '%Stage Lifecycle%', 'no legal name or unauthorized display name leaks into the payload');

  -- authorize display for a minor: guardian documentation required first
  set local role ca101_admin_api;
  perform ca101_grad.admin_update_graduate(a, gid, '{"guardian_authorization_documented":true,"guardian_authorization_note":"Signed release on file, filed 2026-07-01","public_display_authorized":true}');
  reset role;
  set local role ca101_verify;
  v := ca101_grad.verify_attempt('iphash-life-2', t.digest('life1'));
  reset role;
  perform t.ok(v->>'display_name' = 'Stage Lifecycle', 'authorized professional name is shown');
  perform t.ok(v::text not like '%Legal Lifecycle%' and v::text not like '%Signed release%', 'legal name and guardian note never shown even when authorized');

  -- requirement removal blocked while issued
  set local role ca101_admin_api;
  perform t.raises(format('select ca101_grad.admin_update_graduate(%L, %L, ''{"master_methods_complete":false}'')', a, gid), 'CA409', 'cannot remove a requirement while credential is issued');
  perform t.raises(format('select ca101_grad.admin_issue_credential(%L, %L, ''CA101-AAAA-BBBB-CCCC'', t.digest(''dup''), null, null)', a, gid), 'CA409', 'cannot issue twice');
  blob := ca101_grad.admin_get_token_blob(a, gid);
  reset role;
  perform t.ok(blob->>'enc_token' is not null, 'admin can retrieve encrypted token blob for an issued credential');

  -- revoke
  set local role ca101_admin_api;
  perform t.raises(format('select ca101_grad.admin_revoke_credential(%L, %L, '''')', a, gid), 'CA400', 'revocation requires a reason');
  perform ca101_grad.admin_revoke_credential(a, gid, 'Issued in error (test)');
  perform t.raises(format('select ca101_grad.admin_get_token_blob(%L, %L)', a, gid), 'CA409', 'no link retrieval for revoked credential');
  reset role;
  perform t.ok((select enc_token is null from ca101_grad.credential_tokens where credential_id = (r->>'credential_id')::uuid and active), 'ciphertext wiped on revoke');
  set local role ca101_verify;
  v := ca101_grad.verify_attempt('iphash-life-3', t.digest('life1'));
  reset role;
  perform t.ok(v->>'status' = 'revoked', 'revoked credential reports revoked');
  perform t.ok(v::text not like '%Stage Lifecycle%' and v::text not like '%achievement%' and v::text not like '%Issued in error%', 'revoked result exposes no name, date or reason');

  -- reissue after revoke: old token dead, new token works
  set local role ca101_admin_api;
  perform ca101_grad.admin_reissue_credential(a, gid, t.digest('life2'), '\xcafebabe', 'k1', 'Reinstated after review (test)');
  reset role;
  set local role ca101_verify;
  v := ca101_grad.verify_attempt('iphash-life-4', t.digest('life1'));
  perform t.ok(v->>'status' = 'not_found', 'old token no longer works after reissue');
  v := ca101_grad.verify_attempt('iphash-life-5', t.digest('life2'));
  reset role;
  perform t.ok(v->>'status' = 'verified' and v->>'reference' = 'CA101-7K4Q-X9MD-2WBT', 'new token verifies and keeps the same reference');

  -- reissue of an issued credential rotates the token
  set local role ca101_admin_api;
  perform ca101_grad.admin_reissue_credential(a, gid, t.digest('life3'), '\x01', 'k1', 'Rotation (test)');
  reset role;
  set local role ca101_verify;
  perform t.ok(ca101_grad.verify_attempt('iphash-life-6', t.digest('life2'))->>'status' = 'not_found', 'rotated-out token rejected');
  perform t.ok(ca101_grad.verify_attempt('iphash-life-7', t.digest('life3'))->>'status' = 'verified', 'rotated-in token accepted');
  reset role;
  perform t.ok((select count(*) from ca101_grad.credential_tokens where credential_id = (r->>'credential_id')::uuid and active) = 1, 'exactly one active token per credential');
  perform t.ok((select count(*) from ca101_grad.credential_tokens where credential_id = (r->>'credential_id')::uuid and enc_token is not null) = 1, 'only the active token keeps ciphertext');

  -- audit trail
  perform t.ok((select array_agg(action order by id) from ca101_grad.credential_events where graduate_id = gid) @> array['graduate_created','instructor_approval_changed','credential_issued','public_display_changed','credential_link_viewed','credential_revoked','credential_reissued'],
               'audit log contains created / approval / issued / display / link_viewed / revoked / reissued events');
  perform t.ok((select count(*) from ca101_grad.credential_events where details::text ~* '(tok:|deadbeef|cafebabe|digest|token)') = 0, 'audit events contain no tokens, digests or ciphertext');
end $$;

-- ======================= 7. Enumeration resistance =======================
do $$
declare a jsonb; b jsonb;
begin
  set local role ca101_verify;
  a := ca101_grad.verify_attempt('iphash-enum-1', t.digest('nope-1'));
  b := ca101_grad.verify_attempt('iphash-enum-2', t.digest('nope-2'));
  reset role;
  perform t.ok(a = b and a = '{"status": "not_found"}'::jsonb, 'unknown tokens all produce the identical generic not_found response');
end $$;

-- ======================= 8. Rate limiting =======================
delete from ca101_grad.rate_limit_counters;
do $$
declare i int; first_limited int := null; st text;
begin
  set local role ca101_verify;
  for i in 1..30 loop
    st := ca101_grad.verify_attempt('iphash-rl-A', t.digest('rl' || i))->>'status';
    if st = 'rate_limited' and first_limited is null then first_limited := i; end if;
  end loop;
  reset role;
  perform t.ok(first_limited between 11 and 30, 'per-IP limit triggers after at most 10 attempts per minute window (first limited at attempt ' || first_limited || ')');
  set local role ca101_verify;
  perform t.ok(ca101_grad.verify_attempt('iphash-rl-B', t.digest('rl-other'))->>'status' = 'not_found', 'a different IP is unaffected by another IP being limited');
  reset role;
end $$;

delete from ca101_grad.rate_limit_counters;
do $$
declare i int; ok_token jsonb;
begin
  -- failure budget: an IP that already burned 10 failures this hour is blocked, even for a valid token
  for i in 1..10 loop perform ca101_grad.rl_hit('ip:fail:3600:iphash-rl-C', 3600); end loop;
  set local role ca101_verify;
  perform t.ok(ca101_grad.verify_attempt('iphash-rl-C', t.digest('life3'))->>'status' = 'rate_limited', 'IP with exhausted failure budget is rate limited (no found/not-found oracle)');
  perform t.ok(ca101_grad.verify_attempt('iphash-rl-D', t.digest('life3'))->>'status' = 'verified', 'other IPs can still verify a valid token');
  reset role;
end $$;

delete from ca101_grad.rate_limit_counters;
do $$
declare i int; n int := 0;
begin
  -- distributed / spoofed-IP attack: unique IP per request is caught by the GLOBAL limit
  set local role ca101_verify;
  for i in 1..400 loop
    if ca101_grad.verify_attempt('spoofed-' || i, t.digest('dist' || i))->>'status' = 'rate_limited' then n := n + 1; end if;
  end loop;
  reset role;
  perform t.ok(n > 0, 'global limit stops requests that rotate source IPs (' || n || ' of 400 limited)');
end $$;

delete from ca101_grad.rate_limit_counters;
do $$
begin
  for i in 1..200 loop perform ca101_grad.rl_hit('g:fail:600', 600); end loop;
  set local role ca101_verify;
  perform t.ok(ca101_grad.verify_attempt('iphash-rl-E', t.digest('life3'))->>'status' = 'rate_limited', 'global failure budget exhausted -> lookups paused (documented DoS trade-off)');
  reset role;
end $$;

delete from ca101_grad.rate_limit_counters;
do $$
begin
  insert into ca101_grad.rate_limit_counters values ('old', now() - interval '3 days', 5), ('recent', now(), 1);
  perform ca101_grad.rl_purge();
  perform t.ok(not exists (select 1 from ca101_grad.rate_limit_counters where bucket = 'old') and exists (select 1 from ca101_grad.rate_limit_counters where bucket = 'recent'), 'expired counters are purged, current ones kept');
end $$;
delete from ca101_grad.rate_limit_counters;

-- ======================= 9. Audit log immutability and tamper evidence =======================
select t.raises('update ca101_grad.credential_events set action = ''graduate_created''', '42501', 'audit UPDATE blocked even for the table owner');
select t.raises('delete from ca101_grad.credential_events', '42501', 'audit DELETE blocked even for the table owner');
select t.raises('truncate ca101_grad.credential_events', '42501', 'audit TRUNCATE blocked even for the table owner');
do $$
declare res jsonb;
begin
  set local role ca101_admin_api;
  res := ca101_grad.admin_verify_audit_chain('00000000-0000-4000-8000-0000000000aa');
  reset role;
  perform t.ok((res->>'ok')::boolean and (res->>'checked')::int > 5, 'audit hash chain verifies (' || (res->>'checked') || ' events)');
end $$;

-- ======================= 10. Exposure surface checks =======================
select t.ok(not exists (select 1 from information_schema.role_table_grants where table_schema = 'ca101_grad' and grantee in ('anon','authenticated','service_role','PUBLIC','ca101_verify','ca101_admin_api')), 'no table privileges granted to any API-facing role');
select t.ok(not exists (select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'ca101_grad' and c.relkind = 'r' and not c.relrowsecurity), 'RLS enabled on every ca101_grad table');
select t.ok(not exists (select 1 from pg_policies where schemaname = 'ca101_grad'), 'no permissive RLS policies exist');
select t.ok(not has_schema_privilege('anon', 'ca101_grad', 'USAGE') and not has_schema_privilege('authenticated', 'ca101_grad', 'USAGE') and not has_schema_privilege('service_role', 'ca101_grad', 'USAGE'), 'schema USAGE not granted to Supabase API roles');
select t.ok(not exists (select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'ca101_grad' and not p.prosecdef), 'every function is SECURITY DEFINER');
select t.ok(not exists (select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'ca101_grad' and (p.proconfig is null or not p.proconfig::text like '%search_path=%')), 'every function pins search_path');

\echo ALL SQL TESTS PASSED
