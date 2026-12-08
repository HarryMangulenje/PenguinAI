-- Penguin AI: backup space for accounts, history and projects.
-- Run this once in Supabase: open your project, choose SQL Editor, paste everything, press Run.
-- The table cannot be read or changed directly. The app can only use the four functions below,
-- and everything it stores is encrypted on the phone before it is sent, so the server only sees scrambled text.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.penguin_accounts (
  email_hash    text primary key,
  verifier_hash text not null,
  blob          text not null default '',
  updated_at    timestamptz not null default now()
);
alter table public.penguin_accounts enable row level security;   -- no policies: no direct access
revoke all on public.penguin_accounts from anon, authenticated;

create or replace function public.penguin_signup(p_email text, p_verifier text, p_blob text)
returns json language plpgsql security definer set search_path = public, extensions as $$
begin
  if length(coalesce(p_email,'')) <> 64 or length(coalesce(p_verifier,'')) < 32 then
    return json_build_object('ok', false, 'error', 'invalid');
  end if;
  if length(coalesce(p_blob,'')) > 5000000 then
    return json_build_object('ok', false, 'error', 'too_big');
  end if;
  if exists (select 1 from penguin_accounts where email_hash = p_email) then
    return json_build_object('ok', false, 'error', 'exists');
  end if;
  insert into penguin_accounts(email_hash, verifier_hash, blob)
  values (p_email, encode(digest(p_verifier, 'sha256'), 'hex'), coalesce(p_blob, ''));
  return json_build_object('ok', true);
end $$;

create or replace function public.penguin_signin(p_email text, p_verifier text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare b text;
begin
  select blob into b from penguin_accounts
   where email_hash = p_email and verifier_hash = encode(digest(p_verifier, 'sha256'), 'hex');
  if not found then return json_build_object('ok', false, 'error', 'bad'); end if;
  return json_build_object('ok', true, 'blob', b);
end $$;

create or replace function public.penguin_save(p_email text, p_verifier text, p_blob text)
returns json language plpgsql security definer set search_path = public, extensions as $$
begin
  if length(coalesce(p_blob,'')) > 5000000 then
    return json_build_object('ok', false, 'error', 'too_big');
  end if;
  update penguin_accounts set blob = coalesce(p_blob, ''), updated_at = now()
   where email_hash = p_email and verifier_hash = encode(digest(p_verifier, 'sha256'), 'hex');
  if not found then return json_build_object('ok', false, 'error', 'bad'); end if;
  return json_build_object('ok', true);
end $$;

create or replace function public.penguin_delete(p_email text, p_verifier text)
returns json language plpgsql security definer set search_path = public, extensions as $$
begin
  delete from penguin_accounts
   where email_hash = p_email and verifier_hash = encode(digest(p_verifier, 'sha256'), 'hex');
  return json_build_object('ok', found);
end $$;

revoke all on function public.penguin_signup(text,text,text)  from public;
revoke all on function public.penguin_signin(text,text)       from public;
revoke all on function public.penguin_save(text,text,text)    from public;
revoke all on function public.penguin_delete(text,text)       from public;
grant execute on function public.penguin_signup(text,text,text)  to anon;
grant execute on function public.penguin_signin(text,text)       to anon;
grant execute on function public.penguin_save(text,text,text)    to anon;
grant execute on function public.penguin_delete(text,text)       to anon;
