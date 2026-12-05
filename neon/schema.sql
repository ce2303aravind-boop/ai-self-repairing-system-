-- ============================================================================
-- Project Sentinel — Neon Serverless Postgres Schema (Free Tier)
-- Automatically applied on startup when NEON_DATABASE_URL is configured,
-- or paste into Neon Console -> SQL Editor.
-- ============================================================================

create table if not exists public.incidents (
  id text primary key,
  title text not null,
  source text not null,
  category text not null,
  severity text not null,
  status text not null,
  root_cause text not null,
  recommended_action text not null,
  requires_approval boolean not null default false,
  action_params jsonb not null default '{}'::jsonb,
  confidence double precision not null default 0.0,
  ai_engine text not null default 'hybrid',
  anomaly_score double precision not null default 0.0,
  metrics_snapshot jsonb not null default '{}'::jsonb,
  logs_excerpt jsonb not null default '[]'::jsonb,
  security_context jsonb not null default '[]'::jsonb,
  timeline jsonb not null default '[]'::jsonb,
  resolution_notes text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  resolved_at timestamptz
);

create table if not exists public.metrics_snapshots (
  id bigint generated always as identity primary key,
  ts timestamptz not null default now(),
  healthy boolean not null,
  status_code integer not null,
  cpu_percent double precision not null,
  memory_mb double precision not null,
  memory_percent double precision not null,
  latency_ms double precision not null,
  error_rate double precision not null,
  anomaly_score double precision not null,
  is_anomaly boolean not null default false,
  version text not null default 'v2.4.0-stable'
);

create table if not exists public.security_findings (
  id text primary key,
  tool text not null,
  package_or_rule text not null,
  cve_or_rule_id text not null,
  severity text not null,
  title text not null,
  remediation text not null,
  status text not null default 'OPEN',
  raw_payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.audit_logs (
  id text primary key,
  incident_id text references public.incidents(id) on delete set null,
  actor text not null,
  action text not null,
  outcome text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_incidents_status_created on public.incidents (status, created_at desc);
create index if not exists idx_metrics_ts on public.metrics_snapshots (ts desc);
create index if not exists idx_security_severity on public.security_findings (severity, created_at desc);
