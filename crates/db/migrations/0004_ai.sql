-- M4: the AI engine (docs/AI.md). Keys, per-workspace settings, outputs,
-- usage and the Ollama browser bridge.

-- Envelope encryption: one data key per workspace, sealed by the master key
-- with the workspace id as associated data. AI keys are sealed by the data key.
create table workspace_keys (
    workspace_id  uuid primary key references workspaces (id) on delete cascade,
    wrapped       bytea not null,
    created_at    timestamptz not null default now()
);

create table ai_keys (
    id                  uuid primary key,
    workspace_id        uuid not null references workspaces (id) on delete cascade,
    provider            text not null check (provider in ('anthropic', 'openai', 'gemini', 'openai_compatible')),
    label               text not null default '',
    base_url            text,                   -- OpenAI-compatible only; public https
    sealed              bytea not null,         -- the key, sealed with workspace id + key id
    last4               text not null,
    monthly_cap_micros  bigint check (monthly_cap_micros is null or monthly_cap_micros >= 0),
    created_by          uuid references users (id) on delete set null,
    created_at          timestamptz not null default now(),
    check ((provider = 'openai_compatible') = (base_url is not null))
);
create index ai_keys_workspace on ai_keys (workspace_id);

-- routes: {"<task>": [{"key": "<ai_keys.id>" | "platform" | "ollama", "model": "<id>"}, ...]}
create table ai_settings (
    workspace_id  uuid primary key references workspaces (id) on delete cascade,
    off_cloud     boolean not null default false,  -- "Keep scan data off cloud AI"
    routes        jsonb not null default '{}'::jsonb,
    updated_at    timestamptz not null default now()
);

alter table scans
    add column ai_status text not null default 'none'
        check (ai_status in ('none', 'queued', 'running', 'waiting_local', 'done', 'failed')),
    add column ai_tokens bigint not null default 0,
    add column ai_cost_micros bigint,
    -- Set when the holder asks to run the AI pass on their own Ollama; only
    -- the person who asked (a user or guest session id) may answer it.
    add column ai_bridge_model text,
    add column ai_bridge_by uuid;

create table ai_outputs (
    id              uuid primary key,
    scan_id         uuid not null references scans (id) on delete cascade,
    task            text not null,
    subject         text not null,              -- check id, or 'scan'
    output          jsonb not null,
    prompt_version  text not null,
    provider        text,
    model           text,
    source          text not null check (source in ('platform', 'byok', 'ollama', 'bridge', 'rules')),
    created_at      timestamptz not null default now(),
    unique (scan_id, task, subject)
);

create table ai_usage (
    id             bigserial primary key,
    workspace_id   uuid references workspaces (id) on delete cascade,
    scan_id        uuid references scans (id) on delete set null,
    key_id         uuid references ai_keys (id) on delete set null,
    task           text not null,
    provider       text not null,
    model          text not null,
    source         text not null,
    input_tokens   bigint not null,
    output_tokens  bigint not null,
    cost_micros    bigint,
    ok             boolean not null,
    -- A reservation made before the call (worst-case estimate), replaced by
    -- the real numbers afterwards; one left behind still counts.
    pending        boolean not null default false,
    created_at     timestamptz not null default now()
);
create index ai_usage_key_month on ai_usage (key_id, created_at);
create index ai_usage_workspace on ai_usage (workspace_id, created_at desc);
create index ai_usage_scan on ai_usage (scan_id);

-- Requests for the user's local Ollama, run by their open report tab.
create table ai_requests (
    id           uuid primary key,
    scan_id      uuid not null references scans (id) on delete cascade,
    task         text not null,
    body         jsonb not null,                -- the Ollama /api/chat body
    status       text not null default 'pending' check (status in ('pending', 'done', 'expired')),
    reply        jsonb,
    created_at   timestamptz not null default now(),
    answered_at  timestamptz
);
create index ai_requests_pending on ai_requests (scan_id) where status = 'pending';

-- Jobs now also run the AI pass for a finished scan.
alter table jobs drop constraint jobs_kind_check;
alter table jobs drop constraint jobs_one_target;
alter table jobs
    add constraint jobs_kind_check check (kind in ('scan', 'verify', 'ai')),
    add constraint jobs_one_target check (
        (kind in ('scan', 'ai') and scan_id is not null and domain_id is null)
        or (kind = 'verify' and domain_id is not null and scan_id is null)
    );
create unique index jobs_one_ai_per_scan on jobs (scan_id) where kind = 'ai' and status in ('queued', 'running');

-- Grants and row-level security -------------------------------------------------

-- The app role gets only what the API does with it (security review M4, L4):
-- usage and outputs are written by the worker and the system pool.
grant select, insert on workspace_keys to sealant_app;
grant select, insert, delete on ai_keys to sealant_app;
grant select, insert, update on ai_settings to sealant_app;
grant select on ai_outputs, ai_usage to sealant_app;
grant select, update on ai_requests to sealant_app;
grant select, insert, update, delete on workspace_keys, ai_keys, ai_settings, ai_outputs, ai_usage, ai_requests
    to sealant_system;
grant usage, select on sequence ai_usage_id_seq to sealant_system;

alter table workspace_keys enable row level security;
alter table workspace_keys force row level security;
create policy tenant on workspace_keys using (workspace_id = any (app_workspace_ids()));

alter table ai_keys enable row level security;
alter table ai_keys force row level security;
create policy tenant on ai_keys using (workspace_id = any (app_workspace_ids()));

alter table ai_settings enable row level security;
alter table ai_settings force row level security;
create policy tenant on ai_settings using (workspace_id = any (app_workspace_ids()));

alter table ai_outputs enable row level security;
alter table ai_outputs force row level security;
create policy tenant on ai_outputs using (exists (select 1 from scans s where s.id = ai_outputs.scan_id));

alter table ai_requests enable row level security;
alter table ai_requests force row level security;
create policy tenant on ai_requests using (exists (select 1 from scans s where s.id = ai_requests.scan_id));

alter table ai_usage enable row level security;
alter table ai_usage force row level security;
create policy tenant on ai_usage using (
    workspace_id = any (app_workspace_ids())
    or (workspace_id is null and exists (select 1 from scans s where s.id = ai_usage.scan_id))
);
