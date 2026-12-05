-- ============================================================================
-- Project Sentinel — Supabase Postgres + Realtime Schema (Free Tier)
-- Run this in Supabase SQL Editor: https://supabase.com/dashboard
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

-- Enable Row Level Security (RLS) on all exposed tables
alter table public.incidents enable row level security;
alter table public.metrics_snapshots enable row level security;
alter table public.security_findings enable row level security;
alter table public.audit_logs enable row level security;

-- Read-only policies for dashboard clients; writes are performed by Sentinel backend using secret key
create policy "dashboard_read_incidents" on public.incidents
  for select to anon, authenticated using (true);

create policy "dashboard_read_metrics" on public.metrics_snapshots
  for select to anon, authenticated using (true);

create policy "dashboard_read_findings" on public.security_findings
  for select to anon, authenticated using (true);

create policy "dashboard_read_audit_logs" on public.audit_logs
  for select to anon, authenticated using (true);

-- Enable Supabase Realtime replication so Vercel dashboard updates instantly
alter publication supabase_realtime add table public.incidents;
alter publication supabase_realtime add table public.metrics_snapshots;
alter publication supabase_realtime add table public.security_findings;
alter publication supabase_realtime add table public.audit_logs;
