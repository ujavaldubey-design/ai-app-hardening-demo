-- VULNERABLE EXAMPLE (Common Lovable / Bolt / v0 output)
-- DO NOT USE IN PRODUCTION

create table if not exists public.workspaces (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  name text not null,
  plan text not null default 'free',
  stripe_customer_id text,
  created_at timestamptz default now()
);

create table if not exists public.invoices (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid references public.workspaces(id),
  user_id uuid not null,
  amount_cents integer not null,
  status text not null default 'unpaid',
  created_at timestamptz default now()
);

-- BUG 1: Row-Level Security disabled!
-- Any caller with the public anon key can SELECT, UPDATE, or DELETE every customer's rows.
-- BUG 2: No check preventing a user from setting workspaces.plan = 'pro' directly from the browser.
