-- SYSTEM HUD — Supabase Backend Setup
-- Run this once in your Supabase Dashboard -> SQL Editor -> New Query

create table if not exists public.hud_accounts (
  email text primary key,
  pass_hash text not null,
  recovery_hash text not null,
  recovery_norm_hash text not null,
  hud_state jsonb not null default '{}'::jsonb,
  reset_fails integer not null default 0,
  lock_until timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Enable Row Level Security with no direct public policies
-- (Clients only talk through the SECURITY DEFINER functions below)
alter table public.hud_accounts enable row level security;

create or replace function public.hud_check_email(p_email text)
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.hud_accounts where email = lower(trim(p_email))
  );
$$;

create or replace function public.hud_signup(
  p_email text,
  p_pass_hash text,
  p_recovery_hash text,
  p_recovery_norm_hash text,
  p_state jsonb default '{}'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(trim(p_email));
begin
  if v_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Email is required.');
  end if;
  if exists (select 1 from public.hud_accounts where email = v_email) then
    return jsonb_build_object('ok', false, 'error', 'An account with this email already exists.');
  end if;
  insert into public.hud_accounts (email, pass_hash, recovery_hash, recovery_norm_hash, hud_state)
  values (v_email, p_pass_hash, p_recovery_hash, p_recovery_norm_hash, coalesce(p_state, '{}'::jsonb));
  return jsonb_build_object('ok', true, 'email', v_email);
end;
$$;

create or replace function public.hud_signin(
  p_email text,
  p_pass_hash text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.hud_accounts%rowtype;
begin
  select * into v_row from public.hud_accounts where email = lower(trim(p_email));
  if not found then
    return jsonb_build_object('ok', false, 'error', 'Account not found.');
  end if;
  if v_row.pass_hash <> p_pass_hash then
    return jsonb_build_object('ok', false, 'error', 'Incorrect password for this email.');
  end if;
  return jsonb_build_object('ok', true, 'email', v_row.email, 'hud_state', v_row.hud_state);
end;
$$;

create or replace function public.hud_login_recovery(p_hashes text[])
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.hud_accounts%rowtype;
begin
  select * into v_row
  from public.hud_accounts
  where recovery_hash = any(p_hashes) or recovery_norm_hash = any(p_hashes)
  limit 1;

  if not found then
    return jsonb_build_object('ok', false, 'error', 'Recovery code did not match any account.');
  end if;

  return jsonb_build_object('ok', true, 'email', v_row.email, 'hud_state', v_row.hud_state);
end;
$$;

create or replace function public.hud_verify_recovery(
  p_email text,
  p_hashes text[]
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.hud_accounts%rowtype;
  v_fails integer;
begin
  select * into v_row from public.hud_accounts where email = lower(trim(p_email));
  if not found then
    return jsonb_build_object('ok', false, 'error', 'Invalid email or recovery code.');
  end if;
  if v_row.reset_fails >= 5 and v_row.lock_until is not null and now() < v_row.lock_until then
    return jsonb_build_object('ok', false, 'error', 'Password reset temporarily locked. Try again later.');
  end if;
  if not (v_row.recovery_hash = any(p_hashes) or v_row.recovery_norm_hash = any(p_hashes)) then
    v_fails := coalesce(v_row.reset_fails, 0) + 1;
    update public.hud_accounts
    set reset_fails = v_fails,
        lock_until = case when v_fails >= 5 then now() + interval '15 minutes' else lock_until end,
        updated_at = now()
    where email = v_row.email;
    return jsonb_build_object('ok', false, 'error', 'Invalid email or recovery code.');
  end if;
  update public.hud_accounts
  set reset_fails = 0, lock_until = null, updated_at = now()
  where email = v_row.email;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.hud_reset_password(
  p_email text,
  p_old_hashes text[],
  p_new_pass_hash text,
  p_new_recovery_hash text,
  p_new_recovery_norm_hash text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.hud_accounts%rowtype;
begin
  select * into v_row from public.hud_accounts where email = lower(trim(p_email));
  if not found then
    return jsonb_build_object('ok', false, 'error', 'Account not found.');
  end if;
  if not (v_row.recovery_hash = any(p_old_hashes) or v_row.recovery_norm_hash = any(p_old_hashes)) then
    return jsonb_build_object('ok', false, 'error', 'Recovery code verification expired.');
  end if;
  update public.hud_accounts
  set pass_hash = p_new_pass_hash,
      recovery_hash = p_new_recovery_hash,
      recovery_norm_hash = p_new_recovery_norm_hash,
      reset_fails = 0,
      lock_until = null,
      updated_at = now()
  where email = v_row.email;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.hud_sync_state(
  p_email text,
  p_state jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.hud_accounts
  set hud_state = coalesce(p_state, '{}'::jsonb),
      updated_at = now()
  where email = lower(trim(p_email));
  return jsonb_build_object('ok', found);
end;
$$;

grant execute on function public.hud_check_email(text) to anon, authenticated;
grant execute on function public.hud_signup(text, text, text, text, jsonb) to anon, authenticated;
grant execute on function public.hud_signin(text, text) to anon, authenticated;
grant execute on function public.hud_login_recovery(text[]) to anon, authenticated;
grant execute on function public.hud_verify_recovery(text, text[]) to anon, authenticated;
grant execute on function public.hud_reset_password(text, text[], text, text, text) to anon, authenticated;
grant execute on function public.hud_sync_state(text, jsonb) to anon, authenticated;

-- Optional helper for returning OAuth users (Google, Facebook, Apple, Microsoft, LinkedIn, GitHub)
create or replace function public.hud_oauth_login(
  p_email text,
  p_state jsonb default '{}'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(trim(p_email));
  v_row public.hud_accounts%rowtype;
begin
  if v_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Email is required.');
  end if;
  select * into v_row from public.hud_accounts where email = v_email;
  if not found then
    insert into public.hud_accounts (email, pass_hash, recovery_hash, recovery_norm_hash, hud_state)
    values (v_email, 'oauth', 'oauth', 'oauth', coalesce(p_state, '{}'::jsonb))
    returning * into v_row;
  end if;
  return jsonb_build_object('ok', true, 'email', v_row.email, 'hud_state', v_row.hud_state);
end;
$$;

grant execute on function public.hud_oauth_login(text, jsonb) to anon, authenticated;
