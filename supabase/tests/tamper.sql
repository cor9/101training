-- Run as the superuser (supabase_admin). Proves a privileged actor who bypasses the append-only triggers is DETECTED by the hash chain.
\set ON_ERROR_STOP on
begin;
alter table ca101_grad.credential_events disable trigger credential_events_no_update;
update ca101_grad.credential_events set details = '{"forged":true}'::jsonb where id = (select min(id) + 1 from ca101_grad.credential_events);
do $$
declare res jsonb;
begin
  res := ca101_grad.admin_verify_audit_chain('00000000-0000-4000-8000-0000000000aa');
  if (res->>'ok')::boolean then raise exception 'FAIL: forged audit row was not detected'; end if;
  raise notice 'PASS: tampering with an audit row is detected by the hash chain (broken_at=%)', res->>'broken_at';
end $$;
rollback;
\echo TAMPER TEST PASSED
