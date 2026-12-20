-- NEXUS WireGuard client metadata. Private keys are deliberately NOT stored.
create table if not exists public.wg_clients (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  client_name text not null check (char_length(client_name) between 1 and 80),
  public_key text not null,
  assigned_ip inet not null,
  quota_bytes bigint not null default 0 check (quota_bytes >= 0),
  used_bytes bigint not null default 0 check (used_bytes >= 0),
  expires_at timestamptz,
  enabled boolean not null default true,
  server_endpoint text,
  server_public_key text,
  dns text not null default '1.1.1.1, 1.0.0.1',
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(owner_id, public_key),
  unique(owner_id, assigned_ip)
);
alter table public.wg_clients enable row level security;
drop policy if exists "wg clients select own" on public.wg_clients;
create policy "wg clients select own" on public.wg_clients for select to authenticated using ((select auth.uid()) = owner_id);
drop policy if exists "wg clients insert own" on public.wg_clients;
create policy "wg clients insert own" on public.wg_clients for insert to authenticated with check ((select auth.uid()) = owner_id);
drop policy if exists "wg clients update own" on public.wg_clients;
create policy "wg clients update own" on public.wg_clients for update to authenticated using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);
drop policy if exists "wg clients delete own" on public.wg_clients;
create policy "wg clients delete own" on public.wg_clients for delete to authenticated using ((select auth.uid()) = owner_id);
grant select, insert, update, delete on public.wg_clients to authenticated;

create table if not exists public.wg_settings (
  owner_id uuid primary key references auth.users(id) on delete cascade,
  server_endpoint text,
  server_public_key text,
  dns text not null default '1.1.1.1, 1.0.0.1',
  allowed_ips text not null default '0.0.0.0/0, ::/0',
  updated_at timestamptz not null default now()
);
alter table public.wg_settings enable row level security;
drop policy if exists "wg settings select own" on public.wg_settings;
create policy "wg settings select own" on public.wg_settings for select to authenticated using ((select auth.uid()) = owner_id);
drop policy if exists "wg settings insert own" on public.wg_settings;
create policy "wg settings insert own" on public.wg_settings for insert to authenticated with check ((select auth.uid()) = owner_id);
drop policy if exists "wg settings update own" on public.wg_settings;
create policy "wg settings update own" on public.wg_settings for update to authenticated using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);
grant select, insert, update on public.wg_settings to authenticated;
