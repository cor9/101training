-- LOCAL TEST SHIM ONLY: mimics the pieces of a Supabase project the migration depends on.
-- Run as a superuser against an empty database. Never run against a hosted project.
create role anon nologin noinherit;
create role authenticated nologin noinherit;
create role service_role nologin noinherit bypassrls;
create role authenticator login noinherit password 'authenticator';
grant anon, authenticated, service_role to authenticator;
-- Hosted "postgres" is NOT a superuser: createrole + bypassrls, owns the public schema.
create role postgres login createrole createdb bypassrls password 'postgres';
grant anon, authenticated, service_role to postgres;
alter schema public owner to postgres;
grant all on schema public to postgres;
-- Supabase default privileges in public (to prove ca101_grad does not inherit them)
alter default privileges for role postgres in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges for role postgres in schema public grant execute on functions to anon, authenticated, service_role;
