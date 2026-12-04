-- CA101 Graduate Credentials: schema, constraints, audit log, rate limiting, API functions.
-- Target: a DEDICATED Supabase project (Postgres 15+). Not intended for the existing Pages101 / Prep101 / CA101 Directory projects.
--
-- Security model
--  * Everything lives in schema ca101_grad, which is NOT exposed through the Data API (PostgREST/GraphQL).
--  * No table privileges are granted to anon, authenticated, service_role or the API roles. RLS is enabled (no policies) as defense in depth.
--  * Edge Functions connect with the project DB URL and immediately SET LOCAL ROLE to one of two least-privilege roles:
--      ca101_verify     -> EXECUTE on ca101_grad.verify_attempt only (public verification)
--      ca101_admin_api  -> EXECUTE on ca101_grad.admin_* only (authenticated admin API)
--  * All functions are SECURITY DEFINER with an empty search_path. Admin functions re-check ca101_grad.admins themselves.
--  * Administrator authorization is the ca101_grad.admins table, never user-editable JWT metadata.

create schema if not exists ca101_grad;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'ca101_verify') then
    create role ca101_verify nologin noinherit;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'ca101_admin_api') then
    create role ca101_admin_api nologin noinherit;
  end if;
end $$;

-- Allow the migration/connection role to SET ROLE to the API roles.
grant ca101_verify to current_user;
grant ca101_admin_api to current_user;

revoke all on schema ca101_grad from public;
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then revoke all on schema ca101_grad from anon; end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then revoke all on schema ca101_grad from authenticated; end if;
  if exists (select 1 from pg_roles where rolname = 'service_role') then revoke all on schema ca101_grad from service_role; end if;
end $$;
grant usage on schema ca101_grad to ca101_verify, ca101_admin_api;

alter default privileges in schema ca101_grad revoke all on tables from public;
alter default privileges in schema ca101_grad revoke execute on functions from public;

-- ---------------------------------------------------------------------------
-- Administrators (authorization source of truth)
-- ---------------------------------------------------------------------------
create table ca101_grad.admins (
  user_id    uuid primary key,              -- Supabase Auth user id (auth.users.id)
  email      text,
  is_active  boolean not null default true,
  note       text,
  created_at timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Graduates. PRIVATE BY DEFAULT.
-- ---------------------------------------------------------------------------
create table ca101_grad.graduates (
  id                                  uuid primary key default gen_random_uuid(),
  internal_name                       text not null,           -- admin-only; never returned by the public endpoint
  public_display_name                 text,                    -- professional name; public only when authorized
  is_minor                            boolean not null default true,
  achievement_date                    date,
  audition_mastery_complete           boolean not null default false,
  character_lab_complete              boolean not null default false,
  master_methods_complete             boolean not null default false,
  instructor_approved                 boolean not null default false,
  instructor_approved_at              timestamptz,
  instructor_approved_by              uuid,
  public_display_authorized           boolean not null default false,
  guardian_authorization_documented   boolean not null default false,
  guardian_authorization_note         text,                    -- where the documentation is filed; no personal details
  headshot_path                       text,                    -- reserved for future Graduate Studio; never exposed by verification
  created_at                          timestamptz not null default now(),
  created_by                          uuid,
  updated_at                          timestamptz not null default now(),
  constraint graduates_internal_name_len check (char_length(btrim(internal_name)) between 1 and 200),
  constraint graduates_display_name_len  check (public_display_name is null or char_length(btrim(public_display_name)) between 1 and 100),
  constraint graduates_display_requires_name
    check (not public_display_authorized or public_display_name is not null),
  constraint graduates_display_requires_guardian
    check (not public_display_authorized or not is_minor or guardian_authorization_documented),
  constraint graduates_guardian_note_required
    check (not guardian_authorization_documented or (guardian_authorization_note is not null and char_length(btrim(guardian_authorization_note)) > 0)),
  constraint graduates_guardian_note_len check (guardian_authorization_note is null or char_length(guardian_authorization_note) <= 300),
  constraint graduates_approval_consistent check (instructor_approved = (instructor_approved_at is not null))
);

-- ---------------------------------------------------------------------------
-- Credentials (one per graduate) and tokens
-- ---------------------------------------------------------------------------
create table ca101_grad.credentials (
  id               uuid primary key default gen_random_uuid(),
  graduate_id      uuid not null unique references ca101_grad.graduates(id) on delete restrict,
  reference        text not null unique,                       -- human-readable reference; NOT a secret and NOT usable for lookup
  status           text not null check (status in ('issued', 'revoked')),
  achievement_date date not null,
  issued_at        timestamptz not null default now(),
  issued_by        uuid not null,
  revoked_at       timestamptz,
  revoked_by       uuid,
  revoked_reason   text,
  reissue_count    integer not null default 0,
  constraint credentials_reference_format check (reference ~ '^CA101-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$'),
  constraint credentials_revocation_consistent check ((status = 'revoked') = (revoked_at is not null))
);

create table ca101_grad.credential_tokens (
  id             uuid primary key default gen_random_uuid(),
  credential_id  uuid not null references ca101_grad.credentials(id) on delete restrict,
  digest         bytea not null unique,                        -- HMAC-SHA-256(server key, token); the raw token is never stored here
  enc_token      bytea,                                        -- AES-256-GCM ciphertext (key held only by the Edge Function) so admins can re-copy the link; wiped on revoke/reissue
  enc_key_id     text,
  active         boolean not null default true,
  created_at     timestamptz not null default now(),
  deactivated_at timestamptz,
  constraint credential_tokens_digest_len check (octet_length(digest) = 32),
  constraint credential_tokens_active_consistent check (active = (deactivated_at is null)),
  constraint credential_tokens_inactive_wiped check (active or enc_token is null)
);
create unique index credential_tokens_one_active on ca101_grad.credential_tokens (credential_id) where active;

-- ---------------------------------------------------------------------------
-- Append-only, hash-chained audit log
-- ---------------------------------------------------------------------------
create sequence ca101_grad.credential_events_seq;

create table ca101_grad.credential_events (
  id            bigint primary key,
  occurred_at   timestamptz not null default now(),
  actor         uuid,
  action        text not null check (action in (
                  'graduate_created', 'graduate_updated', 'public_display_changed', 'instructor_approval_changed',
                  'credential_issued', 'credential_revoked', 'credential_reissued', 'credential_link_viewed', 'records_exported')),
  graduate_id   uuid,
  credential_id uuid,
  details       jsonb not null default '{}'::jsonb,
  prev_hash     bytea,
  hash          bytea not null
);

create function ca101_grad.events_before_insert() returns trigger
language plpgsql security definer set search_path = '' as $$
declare prev bytea;
begin
  perform pg_advisory_xact_lock(hashtextextended('ca101_grad.credential_events', 0));
  select e.hash into prev from ca101_grad.credential_events e order by e.id desc limit 1;
  new.id := nextval('ca101_grad.credential_events_seq');
  new.prev_hash := prev;
  new.hash := sha256(convert_to(
      coalesce(encode(prev, 'hex'), '') || '|' || new.id::text || '|' || new.occurred_at::text || '|' ||
      coalesce(new.actor::text, '') || '|' || new.action || '|' || coalesce(new.graduate_id::text, '') || '|' ||
      coalesce(new.credential_id::text, '') || '|' || new.details::text, 'UTF8'));
  return new;
end $$;
create trigger credential_events_chain before insert on ca101_grad.credential_events
  for each row execute function ca101_grad.events_before_insert();

create function ca101_grad.events_immutable() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  raise exception 'credential_events is append-only' using errcode = '42501';
end $$;
create trigger credential_events_no_update before update or delete on ca101_grad.credential_events
  for each row execute function ca101_grad.events_immutable();
create trigger credential_events_no_truncate before truncate on ca101_grad.credential_events
  for each statement execute function ca101_grad.events_immutable();

-- ---------------------------------------------------------------------------
-- Rate limiting counters (atomic, fixed window, expiring)
-- ---------------------------------------------------------------------------
create table ca101_grad.rate_limit_counters (
  bucket       text not null,
  window_start timestamptz not null,
  hits         integer not null default 0,
  primary key (bucket, window_start)
);

-- ---------------------------------------------------------------------------
-- RLS (deny by default) and privilege lockdown
-- ---------------------------------------------------------------------------
alter table ca101_grad.admins              enable row level security;
alter table ca101_grad.graduates           enable row level security;
alter table ca101_grad.credentials         enable row level security;
alter table ca101_grad.credential_tokens   enable row level security;
alter table ca101_grad.credential_events   enable row level security;
alter table ca101_grad.rate_limit_counters enable row level security;
revoke all on all tables in schema ca101_grad from public;
revoke all on all sequences in schema ca101_grad from public;
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on all tables in schema ca101_grad from anon;
    revoke all on all sequences in schema ca101_grad from anon;
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    revoke all on all tables in schema ca101_grad from authenticated;
    revoke all on all sequences in schema ca101_grad from authenticated;
  end if;
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    revoke all on all tables in schema ca101_grad from service_role;
    revoke all on all sequences in schema ca101_grad from service_role;
  end if;
end $$;

-- ---------------------------------------------------------------------------
-- Integrity triggers
-- ---------------------------------------------------------------------------
create function ca101_grad.graduates_guard() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  new.updated_at := now();
  -- A graduate with an ISSUED credential may not lose a requirement; revoke first.
  if tg_op = 'UPDATE' and exists (select 1 from ca101_grad.credentials c where c.graduate_id = new.id and c.status = 'issued') then
    if not (new.audition_mastery_complete and new.character_lab_complete and new.master_methods_complete and new.instructor_approved) then
      raise exception 'requirements cannot be removed while a credential is issued; revoke it first' using errcode = 'CA409';
    end if;
  end if;
  return new;
end $$;
create trigger graduates_guard before insert or update on ca101_grad.graduates
  for each row execute function ca101_grad.graduates_guard();

-- Database-enforced issuance rule: all three courses complete + instructor approval + achievement date.
create function ca101_grad.credentials_issue_guard() returns trigger
language plpgsql security definer set search_path = '' as $$
declare g ca101_grad.graduates;
begin
  if new.status = 'issued' then
    select * into g from ca101_grad.graduates where id = new.graduate_id;
    if not found
       or not g.audition_mastery_complete or not g.character_lab_complete or not g.master_methods_complete
       or not g.instructor_approved or g.instructor_approved_at is null then
      raise exception 'credential requires all three courses complete and instructor approval' using errcode = 'CA422';
    end if;
  end if;
  return new;
end $$;
create trigger credentials_issue_guard before insert or update of status on ca101_grad.credentials
  for each row execute function ca101_grad.credentials_issue_guard();

-- Helpers ---------------------------------------------------------------------
create function ca101_grad.assert_admin(p_actor uuid) returns void
language plpgsql stable security definer set search_path = '' as $$
begin
  if p_actor is null or not exists (select 1 from ca101_grad.admins a where a.user_id = p_actor and a.is_active) then
    raise exception 'not authorized' using errcode = '42501';
  end if;
end $$;

create function ca101_grad.log_event(p_actor uuid, p_action text, p_graduate uuid, p_credential uuid, p_details jsonb) returns void
language sql security definer set search_path = '' as $$
  insert into ca101_grad.credential_events (actor, action, graduate_id, credential_id, details)
  values (p_actor, p_action, p_graduate, p_credential, coalesce(p_details, '{}'::jsonb));
$$;

-- ---------------------------------------------------------------------------
-- PUBLIC: verification attempt (rate limit + lookup, one atomic call)
-- Limits (fixed windows): per-IP 10/min and 60/hour; per-IP failures 10/hour;
-- global 300/min; global failures 200/10min. Counters expire after 2 days (opportunistic purge).
-- Returns only: {status: verified|revoked|not_found|rate_limited, ...approved public fields}
-- ---------------------------------------------------------------------------
create function ca101_grad.rl_hit(p_bucket text, p_window_seconds integer) returns integer
language plpgsql security definer set search_path = '' as $$
declare ws timestamptz; n integer;
begin
  ws := to_timestamp(floor(extract(epoch from now()) / p_window_seconds) * p_window_seconds);
  insert into ca101_grad.rate_limit_counters as r (bucket, window_start, hits)
  values (p_bucket, ws, 1)
  on conflict (bucket, window_start) do update set hits = r.hits + 1
  returning r.hits into n;
  return n;
end $$;

create function ca101_grad.rl_peek(p_bucket text, p_window_seconds integer) returns integer
language sql stable security definer set search_path = '' as $$
  select coalesce((select r.hits from ca101_grad.rate_limit_counters r
                   where r.bucket = p_bucket
                     and r.window_start = to_timestamp(floor(extract(epoch from now()) / p_window_seconds) * p_window_seconds)), 0);
$$;

create function ca101_grad.rl_purge() returns void
language sql security definer set search_path = '' as $$
  delete from ca101_grad.rate_limit_counters where window_start < now() - interval '2 days';
$$;

create function ca101_grad.verify_attempt(p_ip_hash text, p_digest bytea) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  c ca101_grad.credentials;
  g ca101_grad.graduates;
  ip text := left(coalesce(p_ip_hash, 'unknown'), 64);
  show_name boolean;
begin
  if random() < 0.02 then perform ca101_grad.rl_purge(); end if;

  -- Total-attempt limits (counted before any lookup so they cannot be used as an oracle)
  if ca101_grad.rl_hit('g:total:60', 60) > 300
     or ca101_grad.rl_hit('ip:total:60:' || ip, 60) > 10
     or ca101_grad.rl_hit('ip:total:3600:' || ip, 3600) > 60 then
    return jsonb_build_object('status', 'rate_limited');
  end if;
  -- Failure limits (already-exhausted failure budgets block further lookups from that source / globally)
  if ca101_grad.rl_peek('ip:fail:3600:' || ip, 3600) >= 10
     or ca101_grad.rl_peek('g:fail:600', 600) >= 200 then
    return jsonb_build_object('status', 'rate_limited');
  end if;

  select cr.* into c
  from ca101_grad.credential_tokens t
  join ca101_grad.credentials cr on cr.id = t.credential_id
  where t.digest = p_digest and t.active;

  if not found then
    perform ca101_grad.rl_hit('ip:fail:3600:' || ip, 3600);
    perform ca101_grad.rl_hit('g:fail:600', 600);
    return jsonb_build_object('status', 'not_found');
  end if;

  if c.status = 'revoked' then
    return jsonb_build_object('status', 'revoked', 'designation', 'CA101 Certified Graduate', 'issuer', 'Child Actor 101');
  end if;

  select * into g from ca101_grad.graduates where id = c.graduate_id;
  show_name := g.public_display_authorized
               and g.public_display_name is not null
               and (not g.is_minor or g.guardian_authorization_documented);

  return jsonb_build_object(
    'status', 'verified',
    'designation', 'CA101 Certified Graduate',
    'reference', c.reference,
    'credential_status', 'Verified',
    'achievement_date', c.achievement_date,
    'program', 'CA101 Training Program',
    'curriculum', '30-week television and film actor training curriculum',
    'issuer', 'Child Actor 101',
    'program_director', 'Corey Ralston',
    'display_name', case when show_name then g.public_display_name else null end);
end $$;

-- ---------------------------------------------------------------------------
-- ADMIN API (every function re-checks ca101_grad.admins)
-- ---------------------------------------------------------------------------
create function ca101_grad.admin_whoami(p_actor uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  perform ca101_grad.assert_admin(p_actor);
  return jsonb_build_object('admin', true);
end $$;

create function ca101_grad.graduate_json(g ca101_grad.graduates, c ca101_grad.credentials) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'id', g.id, 'internal_name', g.internal_name, 'public_display_name', g.public_display_name,
    'is_minor', g.is_minor, 'achievement_date', g.achievement_date,
    'audition_mastery_complete', g.audition_mastery_complete, 'character_lab_complete', g.character_lab_complete,
    'master_methods_complete', g.master_methods_complete,
    'instructor_approved', g.instructor_approved, 'instructor_approved_at', g.instructor_approved_at,
    'public_display_authorized', g.public_display_authorized,
    'guardian_authorization_documented', g.guardian_authorization_documented,
    'guardian_authorization_note', g.guardian_authorization_note,
    'created_at', g.created_at, 'updated_at', g.updated_at,
    'credential_status', coalesce(c.status, 'none'), 'credential_reference', c.reference,
    'credential_issued_at', c.issued_at, 'credential_revoked_at', c.revoked_at, 'credential_revoked_reason', c.revoked_reason,
    'reissue_count', coalesce(c.reissue_count, 0));
$$;

create function ca101_grad.admin_list_graduates(p_actor uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  perform ca101_grad.assert_admin(p_actor);
  return coalesce((select jsonb_agg(ca101_grad.graduate_json(g, c) order by g.created_at desc)
                   from ca101_grad.graduates g left join ca101_grad.credentials c on c.graduate_id = g.id), '[]'::jsonb);
end $$;

create function ca101_grad.admin_get_graduate(p_actor uuid, p_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare g ca101_grad.graduates; c ca101_grad.credentials;
begin
  perform ca101_grad.assert_admin(p_actor);
  select * into g from ca101_grad.graduates where id = p_id;
  if not found then raise exception 'graduate not found' using errcode = 'CA404'; end if;
  select * into c from ca101_grad.credentials where graduate_id = p_id;
  return ca101_grad.graduate_json(g, c);
end $$;

create function ca101_grad.admin_create_graduate(p_actor uuid, p_internal_name text, p_public_display_name text, p_is_minor boolean, p_achievement_date date) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare g ca101_grad.graduates;
begin
  perform ca101_grad.assert_admin(p_actor);
  -- Public display authorization can never be set at creation: private by default.
  insert into ca101_grad.graduates (internal_name, public_display_name, is_minor, achievement_date, created_by)
  values (btrim(p_internal_name), nullif(btrim(p_public_display_name), ''), coalesce(p_is_minor, true), p_achievement_date, p_actor)
  returning * into g;
  perform ca101_grad.log_event(p_actor, 'graduate_created', g.id, null, jsonb_build_object('is_minor', g.is_minor));
  return ca101_grad.graduate_json(g, null);
end $$;

create function ca101_grad.admin_update_graduate(p_actor uuid, p_id uuid, p_patch jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  g ca101_grad.graduates; n ca101_grad.graduates; c ca101_grad.credentials;
  k text; changed text[] := '{}';
  allowed text[] := array['internal_name','public_display_name','is_minor','achievement_date','audition_mastery_complete',
    'character_lab_complete','master_methods_complete','instructor_approved','public_display_authorized',
    'guardian_authorization_documented','guardian_authorization_note'];
begin
  perform ca101_grad.assert_admin(p_actor);
  if p_patch is null or jsonb_typeof(p_patch) <> 'object' then raise exception 'patch must be an object' using errcode = 'CA400'; end if;
  for k in select jsonb_object_keys(p_patch) loop
    if not (k = any(allowed)) then raise exception 'field not editable: %', k using errcode = 'CA400'; end if;
  end loop;
  select * into g from ca101_grad.graduates where id = p_id for update;
  if not found then raise exception 'graduate not found' using errcode = 'CA404'; end if;
  n := g;
  if p_patch ? 'internal_name' then n.internal_name := btrim(p_patch->>'internal_name'); end if;
  if p_patch ? 'public_display_name' then n.public_display_name := nullif(btrim(case when jsonb_typeof(p_patch->'public_display_name') = 'null' then null else p_patch->>'public_display_name' end), ''); end if;
  if p_patch ? 'is_minor' then n.is_minor := (p_patch->>'is_minor')::boolean; end if;
  if p_patch ? 'achievement_date' then n.achievement_date := case when jsonb_typeof(p_patch->'achievement_date') = 'null' then null else (p_patch->>'achievement_date')::date end; end if;
  if p_patch ? 'audition_mastery_complete' then n.audition_mastery_complete := (p_patch->>'audition_mastery_complete')::boolean; end if;
  if p_patch ? 'character_lab_complete' then n.character_lab_complete := (p_patch->>'character_lab_complete')::boolean; end if;
  if p_patch ? 'master_methods_complete' then n.master_methods_complete := (p_patch->>'master_methods_complete')::boolean; end if;
  if p_patch ? 'public_display_authorized' then n.public_display_authorized := (p_patch->>'public_display_authorized')::boolean; end if;
  if p_patch ? 'guardian_authorization_documented' then n.guardian_authorization_documented := (p_patch->>'guardian_authorization_documented')::boolean; end if;
  if p_patch ? 'guardian_authorization_note' then n.guardian_authorization_note := nullif(btrim(case when jsonb_typeof(p_patch->'guardian_authorization_note') = 'null' then null else p_patch->>'guardian_authorization_note' end), ''); end if;
  if p_patch ? 'instructor_approved' then
    n.instructor_approved := (p_patch->>'instructor_approved')::boolean;
    if n.instructor_approved and not g.instructor_approved then n.instructor_approved_at := now(); n.instructor_approved_by := p_actor;
    elsif not n.instructor_approved then n.instructor_approved_at := null; n.instructor_approved_by := null; end if;
  end if;

  if n.internal_name is distinct from g.internal_name then changed := array_append(changed, 'internal_name'::text); end if;
  if n.public_display_name is distinct from g.public_display_name then changed := array_append(changed, 'public_display_name'::text); end if;
  if n.is_minor is distinct from g.is_minor then changed := array_append(changed, 'is_minor'::text); end if;
  if n.achievement_date is distinct from g.achievement_date then changed := array_append(changed, 'achievement_date'::text); end if;
  if n.audition_mastery_complete is distinct from g.audition_mastery_complete then changed := array_append(changed, 'audition_mastery_complete'::text); end if;
  if n.character_lab_complete is distinct from g.character_lab_complete then changed := array_append(changed, 'character_lab_complete'::text); end if;
  if n.master_methods_complete is distinct from g.master_methods_complete then changed := array_append(changed, 'master_methods_complete'::text); end if;
  if n.guardian_authorization_documented is distinct from g.guardian_authorization_documented then changed := array_append(changed, 'guardian_authorization_documented'::text); end if;
  if n.guardian_authorization_note is distinct from g.guardian_authorization_note then changed := array_append(changed, 'guardian_authorization_note'::text); end if;

  update ca101_grad.graduates set
    internal_name = n.internal_name, public_display_name = n.public_display_name, is_minor = n.is_minor,
    achievement_date = n.achievement_date, audition_mastery_complete = n.audition_mastery_complete,
    character_lab_complete = n.character_lab_complete, master_methods_complete = n.master_methods_complete,
    instructor_approved = n.instructor_approved, instructor_approved_at = n.instructor_approved_at,
    instructor_approved_by = n.instructor_approved_by, public_display_authorized = n.public_display_authorized,
    guardian_authorization_documented = n.guardian_authorization_documented,
    guardian_authorization_note = n.guardian_authorization_note
  where id = p_id returning * into n;

  select * into c from ca101_grad.credentials where graduate_id = p_id;
  if array_length(changed, 1) > 0 then
    perform ca101_grad.log_event(p_actor, 'graduate_updated', p_id, c.id, jsonb_build_object('fields', to_jsonb(changed)));
  end if;
  if n.public_display_authorized is distinct from g.public_display_authorized then
    perform ca101_grad.log_event(p_actor, 'public_display_changed', p_id, c.id, jsonb_build_object('from', g.public_display_authorized, 'to', n.public_display_authorized));
  end if;
  if n.instructor_approved is distinct from g.instructor_approved then
    perform ca101_grad.log_event(p_actor, 'instructor_approval_changed', p_id, c.id, jsonb_build_object('from', g.instructor_approved, 'to', n.instructor_approved));
  end if;
  return ca101_grad.graduate_json(n, c);
end $$;

create function ca101_grad.admin_issue_credential(p_actor uuid, p_graduate_id uuid, p_reference text, p_digest bytea, p_enc bytea, p_key_id text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare g ca101_grad.graduates; c ca101_grad.credentials;
begin
  perform ca101_grad.assert_admin(p_actor);
  select * into g from ca101_grad.graduates where id = p_graduate_id for update;
  if not found then raise exception 'graduate not found' using errcode = 'CA404'; end if;
  if exists (select 1 from ca101_grad.credentials where graduate_id = p_graduate_id) then
    raise exception 'a credential already exists for this graduate; use reissue' using errcode = 'CA409';
  end if;
  if g.achievement_date is null then raise exception 'achievement date is required' using errcode = 'CA422'; end if;
  insert into ca101_grad.credentials (graduate_id, reference, status, achievement_date, issued_by)
  values (p_graduate_id, p_reference, 'issued', g.achievement_date, p_actor) returning * into c;   -- trigger enforces requirements
  insert into ca101_grad.credential_tokens (credential_id, digest, enc_token, enc_key_id) values (c.id, p_digest, p_enc, p_key_id);
  perform ca101_grad.log_event(p_actor, 'credential_issued', p_graduate_id, c.id, jsonb_build_object('reference', c.reference));
  return jsonb_build_object('credential_id', c.id, 'reference', c.reference);
end $$;

create function ca101_grad.admin_revoke_credential(p_actor uuid, p_graduate_id uuid, p_reason text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare c ca101_grad.credentials;
begin
  perform ca101_grad.assert_admin(p_actor);
  if p_reason is null or char_length(btrim(p_reason)) = 0 or char_length(p_reason) > 500 then
    raise exception 'a reason (1-500 characters) is required' using errcode = 'CA400';
  end if;
  select * into c from ca101_grad.credentials where graduate_id = p_graduate_id for update;
  if not found then raise exception 'no credential for this graduate' using errcode = 'CA404'; end if;
  if c.status <> 'issued' then raise exception 'credential is not issued' using errcode = 'CA409'; end if;
  update ca101_grad.credentials set status = 'revoked', revoked_at = now(), revoked_by = p_actor, revoked_reason = btrim(p_reason) where id = c.id;
  update ca101_grad.credential_tokens set enc_token = null, enc_key_id = null where credential_id = c.id;   -- stop link retrieval; digest stays so the link reports "revoked"
  perform ca101_grad.log_event(p_actor, 'credential_revoked', p_graduate_id, c.id, jsonb_build_object('reference', c.reference, 'reason', btrim(p_reason)));
  return jsonb_build_object('reference', c.reference, 'status', 'revoked');
end $$;

create function ca101_grad.admin_reissue_credential(p_actor uuid, p_graduate_id uuid, p_digest bytea, p_enc bytea, p_key_id text, p_reason text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare c ca101_grad.credentials; was_revoked boolean;
begin
  perform ca101_grad.assert_admin(p_actor);
  if p_reason is null or char_length(btrim(p_reason)) = 0 or char_length(p_reason) > 500 then
    raise exception 'a reason (1-500 characters) is required' using errcode = 'CA400';
  end if;
  select * into c from ca101_grad.credentials where graduate_id = p_graduate_id for update;
  if not found then raise exception 'no credential for this graduate' using errcode = 'CA404'; end if;
  was_revoked := c.status = 'revoked';
  -- Old tokens stop working entirely (they will report "not found").
  update ca101_grad.credential_tokens set active = false, deactivated_at = now(), enc_token = null, enc_key_id = null
   where credential_id = c.id and active;
  insert into ca101_grad.credential_tokens (credential_id, digest, enc_token, enc_key_id) values (c.id, p_digest, p_enc, p_key_id);
  update ca101_grad.credentials
     set status = 'issued', revoked_at = null, revoked_by = null, revoked_reason = null, reissue_count = reissue_count + 1
   where id = c.id;     -- trigger re-checks requirements
  perform ca101_grad.log_event(p_actor, 'credential_reissued', p_graduate_id, c.id,
          jsonb_build_object('reference', c.reference, 'was_revoked', was_revoked, 'reason', btrim(p_reason)));
  return jsonb_build_object('reference', c.reference, 'status', 'issued');
end $$;

create function ca101_grad.admin_get_token_blob(p_actor uuid, p_graduate_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare c ca101_grad.credentials; t ca101_grad.credential_tokens;
begin
  perform ca101_grad.assert_admin(p_actor);
  select * into c from ca101_grad.credentials where graduate_id = p_graduate_id;
  if not found then raise exception 'no credential for this graduate' using errcode = 'CA404'; end if;
  if c.status <> 'issued' then raise exception 'credential is not issued' using errcode = 'CA409'; end if;
  select * into t from ca101_grad.credential_tokens where credential_id = c.id and active;
  if not found or t.enc_token is null then raise exception 'link not retrievable; reissue the credential' using errcode = 'CA409'; end if;
  perform ca101_grad.log_event(p_actor, 'credential_link_viewed', p_graduate_id, c.id, jsonb_build_object('reference', c.reference));
  return jsonb_build_object('reference', c.reference, 'enc_token', encode(t.enc_token, 'base64'), 'enc_key_id', t.enc_key_id, 'credential_id', c.id);
end $$;

create function ca101_grad.admin_history(p_actor uuid, p_graduate_id uuid, p_limit integer default 200) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  perform ca101_grad.assert_admin(p_actor);
  return coalesce((select jsonb_agg(x order by x.id desc) from (
            select e.id, e.occurred_at, e.actor, e.action, e.graduate_id, e.credential_id, e.details
            from ca101_grad.credential_events e
            where p_graduate_id is null or e.graduate_id = p_graduate_id
            order by e.id desc limit least(greatest(coalesce(p_limit, 200), 1), 1000)) x), '[]'::jsonb);
end $$;

create function ca101_grad.admin_export(p_actor uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb;
begin
  perform ca101_grad.assert_admin(p_actor);
  select coalesce(jsonb_agg(jsonb_build_object(
      'graduate_id', g.id, 'credential_reference', c.reference, 'credential_status', coalesce(c.status, 'none'),
      'internal_name', g.internal_name, 'public_display_name', g.public_display_name, 'is_minor', g.is_minor,
      'achievement_date', g.achievement_date, 'audition_mastery_complete', g.audition_mastery_complete,
      'character_lab_complete', g.character_lab_complete, 'master_methods_complete', g.master_methods_complete,
      'instructor_approved', g.instructor_approved, 'public_display_authorized', g.public_display_authorized,
      'guardian_authorization_documented', g.guardian_authorization_documented,
      'credential_issued_at', c.issued_at, 'credential_revoked_at', c.revoked_at, 'reissue_count', coalesce(c.reissue_count, 0),
      'created_at', g.created_at, 'updated_at', g.updated_at) order by g.created_at), '[]'::jsonb)
    into r from ca101_grad.graduates g left join ca101_grad.credentials c on c.graduate_id = g.id;
  perform ca101_grad.log_event(p_actor, 'records_exported', null, null, jsonb_build_object('count', jsonb_array_length(r)));
  return r;
end $$;

create function ca101_grad.admin_verify_audit_chain(p_actor uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare e record; prev bytea := null; expected bytea; n integer := 0;
begin
  perform ca101_grad.assert_admin(p_actor);
  for e in select * from ca101_grad.credential_events order by id loop
    expected := sha256(convert_to(
      coalesce(encode(prev, 'hex'), '') || '|' || e.id::text || '|' || e.occurred_at::text || '|' ||
      coalesce(e.actor::text, '') || '|' || e.action || '|' || coalesce(e.graduate_id::text, '') || '|' ||
      coalesce(e.credential_id::text, '') || '|' || e.details::text, 'UTF8'));
    if e.prev_hash is distinct from prev or e.hash <> expected then
      return jsonb_build_object('ok', false, 'broken_at', e.id, 'checked', n);
    end if;
    prev := e.hash; n := n + 1;
  end loop;
  return jsonb_build_object('ok', true, 'checked', n);
end $$;

-- ---------------------------------------------------------------------------
-- Function privileges: nobody by default; each role only its own surface.
-- ---------------------------------------------------------------------------
revoke execute on all functions in schema ca101_grad from public;
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then revoke execute on all functions in schema ca101_grad from anon; end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then revoke execute on all functions in schema ca101_grad from authenticated; end if;
  if exists (select 1 from pg_roles where rolname = 'service_role') then revoke execute on all functions in schema ca101_grad from service_role; end if;
end $$;

grant execute on function ca101_grad.verify_attempt(text, bytea) to ca101_verify;

grant execute on function
  ca101_grad.admin_whoami(uuid),
  ca101_grad.admin_list_graduates(uuid),
  ca101_grad.admin_get_graduate(uuid, uuid),
  ca101_grad.admin_create_graduate(uuid, text, text, boolean, date),
  ca101_grad.admin_update_graduate(uuid, uuid, jsonb),
  ca101_grad.admin_issue_credential(uuid, uuid, text, bytea, bytea, text),
  ca101_grad.admin_revoke_credential(uuid, uuid, text),
  ca101_grad.admin_reissue_credential(uuid, uuid, bytea, bytea, text, text),
  ca101_grad.admin_get_token_blob(uuid, uuid),
  ca101_grad.admin_history(uuid, uuid, integer),
  ca101_grad.admin_export(uuid),
  ca101_grad.admin_verify_audit_chain(uuid)
to ca101_admin_api;
