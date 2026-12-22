-- M3: accounts, sessions, workspaces, invitations, domains, audit log, and
-- row-level security (docs/PLAN.md section 10 and its revisions).

-- Roles are cluster-wide, so create them only once (each sqlx::test database
-- runs this migration again). The services log in as these roles directly;
-- neither is a superuser, and the migrator's own credential is never given
-- to a running service (security review M3, finding 3):
--   sealant_app     the API's tenant data, under row-level security
--   sealant_system  auth tables, shared counters and the worker; BYPASSRLS
-- Creating a BYPASSRLS role needs a superuser: run migrations as one, or
-- create the roles beforehand.
-- Idempotent, and quiet when parallel test databases race on the same roles.
do $$
begin
    begin
        create role sealant_app;
    exception when duplicate_object or unique_violation then null;
    end;
    begin
        create role sealant_system;
    exception when duplicate_object or unique_violation then null;
    end;
    if exists (select from pg_roles where rolname = 'sealant_app'
               and (not rolcanlogin or rolsuper or rolbypassrls or rolcreatedb or rolcreaterole or rolinherit)) then
        alter role sealant_app login nosuperuser nobypassrls nocreatedb nocreaterole noinherit;
    end if;
    if exists (select from pg_roles where rolname = 'sealant_system'
               and (not rolcanlogin or rolsuper or not rolbypassrls or rolcreatedb or rolcreaterole or rolinherit)) then
        alter role sealant_system login nosuperuser bypassrls nocreatedb nocreaterole noinherit;
    end if;
end
$$;

-- Sets a service role's password from the migrate step (DDL can't take bind
-- parameters). Only the migrator may call it.
create function sealant_set_password(role_name text, pw text) returns void language plpgsql as $$
begin
    if role_name not in ('sealant_app', 'sealant_system') then
        raise exception 'not a Sealant service role: %', role_name;
    end if;
    execute format('alter role %I password %L', role_name, pw);
end
$$;
revoke all on function sealant_set_password(text, text) from public;

-- Request settings, NULL when unset or reset to '' on a reused connection.
create function app_workspace_ids() returns uuid[] language sql stable as
$$ select nullif(current_setting('app.workspace_ids', true), '')::uuid[] $$;
create function app_guest_session_id() returns uuid language sql stable as
$$ select nullif(current_setting('app.guest_session_id', true), '')::uuid $$;

-- Identity -------------------------------------------------------------------

create table users (
    id                 uuid primary key,
    email              text not null check (email = lower(email)),
    email_verified_at  timestamptz,
    password_hash      text,                       -- argon2id PHC string, null for OAuth/magic-link-only
    totp_secret_enc    bytea,                      -- XChaCha20-Poly1305, user id as associated data
    totp_enabled_at    timestamptz,
    totp_last_step     bigint,                     -- last accepted time step, so a code works once
    created_at         timestamptz not null default now()
);
create unique index users_email on users (email);

create table recovery_codes (
    id         uuid primary key,
    user_id    uuid not null references users (id) on delete cascade,
    code_hash  text not null,                      -- argon2id
    used_at    timestamptz
);
create index recovery_codes_user on recovery_codes (user_id);

create table oauth_identities (
    provider    text not null check (provider in ('github', 'google')),
    subject     text not null,
    user_id     uuid not null references users (id) on delete cascade,
    created_at  timestamptz not null default now(),
    primary key (provider, subject)
);
create index oauth_identities_user on oauth_identities (user_id);

create table sessions (
    id             uuid primary key,
    user_id        uuid not null references users (id) on delete cascade,
    token_hash     bytea not null unique,          -- sha256 of the cookie value
    csrf_token     text not null,
    mfa_pending    boolean not null,               -- true until TOTP or a recovery code is accepted
    mfa_attempts   integer not null default 0,
    ip_prefix      text not null,
    user_agent     text not null default '' check (length(user_agent) <= 256),
    created_at     timestamptz not null default now(),
    last_seen_at   timestamptz not null default now(),
    expires_at     timestamptz not null
);
create index sessions_user on sessions (user_id);
create index sessions_expires on sessions (expires_at);

-- One-time links. 'signup' carries the new account's password hash: the
-- account is only created when the address owner clicks, so there are never
-- unverified accounts whose password someone else chose. 'magic' signs in
-- (or signs up) by email alone.
create table email_tokens (
    id             uuid primary key,
    purpose        text not null check (purpose in ('signup', 'magic')),
    token_hash     bytea not null unique,
    email          text not null check (email = lower(email)),
    password_hash  text,
    -- SHA-256 of a cookie set in the browser that asked for the link. A link
    -- opened elsewhere needs an explicit confirmation, never uses the
    -- password above and never claims guest scans (security review M3, 1 and 2).
    browser_hash   bytea not null,
    expires_at     timestamptz not null,
    used_at        timestamptz
);
create index email_tokens_email on email_tokens (email) where used_at is null;
create index email_tokens_expires on email_tokens (expires_at);

-- Mail kept here instead of sent when no RESEND_API_KEY is set (dev and tests).
create table outbox (
    id          bigserial primary key,
    to_email    text not null,
    subject     text not null,
    text_body   text not null,
    created_at  timestamptz not null default now()
);

-- Tenancy ---------------------------------------------------------------------

create table workspaces (
    id                 uuid primary key,
    name               text not null check (length(name) between 1 and 80),
    kind               text not null check (kind in ('personal', 'team')),
    plan_id            text not null default 'free',
    require_owner_2fa  boolean not null default false,
    created_at         timestamptz not null default now()
);

create table memberships (
    workspace_id  uuid not null references workspaces (id) on delete cascade,
    user_id       uuid not null references users (id) on delete cascade,
    role          text not null check (role in ('owner', 'admin', 'member', 'viewer')),
    created_at    timestamptz not null default now(),
    primary key (workspace_id, user_id)
);
create index memberships_user on memberships (user_id);

create table invitations (
    id           uuid primary key,
    workspace_id uuid not null references workspaces (id) on delete cascade,
    email        text not null check (email = lower(email)),
    role         text not null check (role in ('admin', 'member', 'viewer')),
    token_hash   bytea not null unique,
    invited_by   uuid references users (id) on delete set null,
    created_at   timestamptz not null default now(),
    expires_at   timestamptz not null,
    accepted_at  timestamptz
);
create index invitations_workspace on invitations (workspace_id);

create table domains (
    id               uuid primary key,
    workspace_id     uuid not null references workspaces (id) on delete cascade,
    host             text not null check (host = lower(host)),
    method           text not null check (method in ('dns', 'file', 'meta')),
    token            text not null,               -- public by design: it's published on the site
    verified_at      timestamptz,
    last_checked_at  timestamptz,
    last_error       text,
    created_at       timestamptz not null default now(),
    unique (workspace_id, host)
);

create table audit_log (
    id            bigserial primary key,
    workspace_id  uuid references workspaces (id) on delete cascade,
    user_id       uuid references users (id) on delete set null,
    action        text not null,
    target        text not null default '',
    ip_prefix     text not null default '',
    meta          jsonb not null default '{}',     -- never secrets
    at            timestamptz not null default now()
);
create index audit_log_workspace on audit_log (workspace_id, at desc);
create index audit_log_user on audit_log (user_id, at desc);

-- Scans and jobs --------------------------------------------------------------

alter table scans
    add constraint scans_workspace_fk foreign key (workspace_id) references workspaces (id) on delete cascade,
    add column created_by uuid references users (id) on delete set null,
    add column downgraded_reason text;          -- set when a verified scan dropped to passive
create index scans_workspace on scans (workspace_id, created_at desc);

-- Jobs now run scans or domain verifications.
alter table jobs
    add column kind text not null default 'scan' check (kind in ('scan', 'verify')),
    add column domain_id uuid references domains (id) on delete cascade,
    alter column scan_id drop not null,
    add constraint jobs_one_target check (
        (kind = 'scan' and scan_id is not null and domain_id is null)
        or (kind = 'verify' and domain_id is not null and scan_id is null)
    );
-- One waiting or running check per domain, enforced by the database.
create unique index jobs_one_check_per_domain on jobs (domain_id) where status in ('queued', 'running');

-- Grants ----------------------------------------------------------------------

grant usage on schema public to sealant_app, sealant_system;
grant select, insert, update, delete on all tables in schema public to sealant_system;
grant usage, select on all sequences in schema public to sealant_system;
alter default privileges in schema public grant select, insert, update, delete on tables to sealant_system;
alter default privileges in schema public grant usage, select on sequences to sealant_system;

-- The app role sees tenant tables only, through the policies below.
-- (Audit rows are written and read on the system pool only.)
grant select, insert, update, delete on workspaces, memberships, invitations, domains, scans, findings,
    scan_events to sealant_app;
grant usage, select on sequence scan_events_id_seq to sealant_app;
grant execute on function app_workspace_ids(), app_guest_session_id() to sealant_app, sealant_system;

-- Row-level security ----------------------------------------------------------
-- FORCE applies the policies to the table owner too. Only sealant_system
-- (BYPASSRLS) and superusers skip them.

alter table workspaces enable row level security;
alter table workspaces force row level security;
create policy tenant on workspaces using (id = any (app_workspace_ids()));

alter table memberships enable row level security;
alter table memberships force row level security;
create policy tenant on memberships using (workspace_id = any (app_workspace_ids()));

alter table invitations enable row level security;
alter table invitations force row level security;
create policy tenant on invitations using (workspace_id = any (app_workspace_ids()));

alter table domains enable row level security;
alter table domains force row level security;
create policy tenant on domains using (workspace_id = any (app_workspace_ids()));

alter table audit_log enable row level security;
alter table audit_log force row level security;
create policy tenant on audit_log using (workspace_id = any (app_workspace_ids()));

alter table scans enable row level security;
alter table scans force row level security;
create policy tenant on scans using (
    workspace_id = any (app_workspace_ids()) or guest_session_id = app_guest_session_id()
);

-- Child rows follow their scan, so a guest scan claimed mid-run stays whole.
alter table findings enable row level security;
alter table findings force row level security;
create policy tenant on findings using (exists (select 1 from scans s where s.id = findings.scan_id));

alter table scan_events enable row level security;
alter table scan_events force row level security;
create policy tenant on scan_events using (exists (select 1 from scans s where s.id = scan_events.scan_id));
