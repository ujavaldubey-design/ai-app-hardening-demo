-- HARDENED EXAMPLE (FastStack Digital AI-App Rescue Pattern)
-- Run against Supabase Postgres with strict tenant/owner isolation.

create table if not exists public.workspaces (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  plan text not null default 'free' check (plan in ('free', 'starter', 'pro')),
  stripe_customer_id text unique,
  created_at timestamptz not null default now()
);

create table if not exists public.invoices (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  amount_cents integer not null check (amount_cents >= 0),
  status text not null default 'unpaid' check (status in ('unpaid', 'paid', 'refunded')),
  created_at timestamptz not null default now()
);

create table if not exists public.processed_webhook_events (
  event_id text primary key,
  processed_at timestamptz not null default now()
);

-- 1. Enable RLS on EVERY table (default deny)
alter table public.workspaces enable row level security;
alter table public.invoices enable row level security;
alter table public.processed_webhook_events enable row level security;

-- 2. Strict owner-only policies for workspaces (plan/billing updated ONLY via service role)
drop policy if exists "workspaces_select_own" on public.workspaces;
create policy "workspaces_select_own"
  on public.workspaces for select
  to authenticated
  using (auth.uid() = owner_id);

drop policy if exists "workspaces_insert_own" on public.workspaces;
create policy "workspaces_insert_own"
  on public.workspaces for insert
  to authenticated
  with check (auth.uid() = owner_id and plan = 'free');

drop policy if exists "workspaces_update_name_own" on public.workspaces;
create policy "workspaces_update_name_own"
  on public.workspaces for update
  to authenticated
  using (auth.uid() = owner_id)
  with check (auth.uid() = owner_id);

-- Prevent authenticated/anon users from escalating plan/billing columns; allow updating ONLY name
revoke update on public.workspaces from anon, authenticated;
grant update (name) on public.workspaces to authenticated;

-- 3. Strict owner-only read for invoices (writes reserved for verified server webhook)
drop policy if exists "invoices_select_own" on public.invoices;
create policy "invoices_select_own"
  on public.invoices for select
  to authenticated
  using (auth.uid() = user_id);

-- 4. No public/authenticated access to webhook idempotency log (service role only)
revoke all on public.processed_webhook_events from authenticated, anon;
