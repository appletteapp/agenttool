-- M1: guest sessions, scans, the job queue, live events and findings.
-- Workspaces, users and row-level security arrive in M3 (docs/PLAN.md section 2).

create table guest_sessions (
    id          uuid primary key,
    token_hash  bytea not null unique,          -- sha256 of the cookie; the token itself is never stored
    ip_prefix   text not null,                  -- /32 for IPv4, /64 for IPv6
    created_at  timestamptz not null default now(),
    expires_at  timestamptz not null
);
create index guest_sessions_expires on guest_sessions (expires_at);

create table scans (
    id                uuid primary key,
    workspace_id      uuid,                     -- foreign key added with workspaces in M3
    guest_session_id  uuid references guest_sessions (id) on delete cascade,
    ip_prefix         text not null,
    target_url        text not null,
    target_host       text not null,
    preset_id         text not null,
    verified          boolean not null default false,
    status            text not null default 'queued'
                      check (status in ('queued', 'running', 'done', 'failed', 'cancelled')),
    error             text,
    score             smallint,
    grade             text,
    summary           text,
    requests_made     integer not null default 0,
    created_at        timestamptz not null default now(),
    started_at        timestamptz,
    finished_at       timestamptz,
    expires_at        timestamptz not null,
    check (num_nonnulls(workspace_id, guest_session_id) = 1)
);
create index scans_guest on scans (guest_session_id, created_at);
create index scans_ip on scans (ip_prefix, created_at);
create index scans_host on scans (target_host, created_at);
create index scans_running_host on scans (target_host) where status in ('queued', 'running');
create index scans_expires on scans (expires_at);

create table jobs (
    id          bigserial primary key,
    scan_id     uuid not null references scans (id) on delete cascade,
    status      text not null default 'queued' check (status in ('queued', 'running', 'done', 'failed')),
    run_after   timestamptz not null default now(),
    locked_at   timestamptz,
    locked_by   text,
    attempts    integer not null default 0,
    last_error  text
);
create index jobs_queued on jobs (run_after) where status = 'queued';
create index jobs_running on jobs (locked_at) where status = 'running';

create table scan_events (
    id       bigserial primary key,
    scan_id  uuid not null references scans (id) on delete cascade,
    kind     text not null,
    data     jsonb not null,
    at       timestamptz not null default now()
);
create index scan_events_scan on scan_events (scan_id, id);

create table findings (
    id                  uuid primary key,
    scan_id             uuid not null references scans (id) on delete cascade,
    check_id            text not null,
    family              text not null,
    title               text not null,
    severity            text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
    confidence          text not null check (confidence in ('confirmed', 'likely', 'needs_review')),
    cwe                 integer,
    owasp               text,
    location            text not null,
    evidence            text not null check (octet_length(evidence) <= 8192),
    secret_fingerprint  text,                   -- sha256 + first 4 and last 4 characters; never the value
    impact              text not null,
    fix                 text not null,
    status              text not null default 'open'
                        check (status in ('open', 'fixed', 'accepted_risk', 'false_positive')),
    dedupe_key          text not null,
    created_at          timestamptz not null default now()
);
create index findings_scan on findings (scan_id);
