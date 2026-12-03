-- V CUBE INFRA SOLUTIONS - Supabase setup. Safe to re-run. Paste into SQL Editor > Run.
-- Optional first: inspect your current tables
-- select table_name,column_name,data_type from information_schema.columns
--  where table_schema='public' and table_name in ('organizations','profiles','app_records') order by 1,ordinal_position;

create extension if not exists pgcrypto;

-- 1. Tables (created only if missing) + any missing columns
create table if not exists public.organizations(id uuid primary key default gen_random_uuid(), name text);
create table if not exists public.profiles(id uuid primary key references auth.users(id) on delete cascade);
create table if not exists public.app_records(id uuid primary key default gen_random_uuid());

alter table public.organizations add column if not exists name text;
alter table public.organizations add column if not exists created_at timestamptz default now();
alter table public.profiles add column if not exists org_id uuid references public.organizations(id);
alter table public.profiles add column if not exists email text;
alter table public.profiles add column if not exists full_name text;
alter table public.profiles add column if not exists role text default 'admin';
alter table public.app_records add column if not exists org_id uuid references public.organizations(id) on delete cascade;
alter table public.app_records add column if not exists collection text;
alter table public.app_records add column if not exists rec_id text;
alter table public.app_records add column if not exists data jsonb not null default '{}'::jsonb;
alter table public.app_records add column if not exists created_by uuid default auth.uid();
alter table public.app_records add column if not exists created_at timestamptz default now();
alter table public.app_records add column if not exists updated_at timestamptz default now();
create unique index if not exists app_records_org_coll_rec on public.app_records(org_id, collection, rec_id);

-- 2. Company + link existing logins (max 3) to it
insert into public.organizations(name) select 'V CUBE INFRA SOLUTIONS' where not exists (select 1 from public.organizations);
insert into public.profiles(id, org_id, email)
  select u.id, (select id from public.organizations order by created_at limit 1), u.email
  from auth.users u where not exists (select 1 from public.profiles p where p.id = u.id)
  order by u.created_at limit 3;

-- 3. Row Level Security helper + policies
create or replace function public.current_org() returns uuid
language sql stable security definer set search_path = public as
$$ select org_id from public.profiles where id = auth.uid() $$;
revoke all on function public.current_org() from public, anon;
grant execute on function public.current_org() to authenticated;

alter table public.organizations enable row level security;
alter table public.profiles enable row level security;
alter table public.app_records enable row level security;

drop policy if exists vc_org_select on public.organizations;
create policy vc_org_select on public.organizations for select to authenticated using (id = public.current_org());
drop policy if exists vc_org_update on public.organizations;
create policy vc_org_update on public.organizations for update to authenticated using (id = public.current_org()) with check (id = public.current_org());

drop policy if exists vc_prof_select on public.profiles;
create policy vc_prof_select on public.profiles for select to authenticated using (org_id = public.current_org());
drop policy if exists vc_prof_update on public.profiles;
create policy vc_prof_update on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and org_id = public.current_org());

drop policy if exists vc_rec_all on public.app_records;
create policy vc_rec_all on public.app_records for all to authenticated
  using (org_id = public.current_org()) with check (org_id = public.current_org());

-- 4. Hard limit of 3 users per organization (enforced by the database)
create or replace function public.vc_limit_profiles() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from public.profiles where org_id = new.org_id) >= 3 then
    raise exception 'Maximum of 3 users reached';
  end if;
  return new;
end $$;
drop trigger if exists vc_limit_profiles_trg on public.profiles;
create trigger vc_limit_profiles_trg before insert on public.profiles for each row execute function public.vc_limit_profiles();

-- New Auth users (created in Dashboard) automatically get a profile; the 4th is rejected.
create or replace function public.vc_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id, org_id, email, role)
  values (new.id, (select id from public.organizations order by created_at limit 1), new.email, 'admin')
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists vc_on_auth_user on auth.users;
create trigger vc_on_auth_user after insert on auth.users for each row execute function public.vc_new_user();
