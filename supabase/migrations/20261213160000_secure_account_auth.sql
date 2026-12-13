create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  auth_email text not null unique check (auth_email like 'koder-%@accounts.invalid'),
  account_code text not null check (length(trim(account_code)) between 1 and 64),
  account_code_normalized text generated always as (lower(normalize(trim(account_code), NFC))) stored unique,
  display_name text not null check (length(trim(display_name)) between 2 and 32),
  role text not null default 'user' check (role in ('user', 'vip', 'moderator', 'owner', 'admin2', 'kody')),
  visual_preset text not null default 'ciemna' check (visual_preset in ('jasna', 'ciemna', 'jesienna', 'fioletowa')),
  theme_color text not null default '#38BDF8' check (theme_color ~ '^#[0-9A-Fa-f]{6}$'),
  background_color text not null default '#0b1120' check (background_color ~ '^#[0-9A-Fa-f]{6}$'),
  button_color text not null default '#10B981' check (button_color ~ '^#[0-9A-Fa-f]{6}$'),
  is_test_account boolean not null default false,
  expires_at timestamptz,
  disabled_at timestamptz,
  legacy_profile_migrated_at timestamptz,
  created_at timestamptz not null default now(),
  constraint reserved_account_roles check (
    (account_code_normalized = 'admin2' and role in ('owner', 'admin2'))
    or (account_code_normalized = 'kody' and role in ('owner', 'kody'))
    or (account_code_normalized not in ('admin2', 'kody') and role not in ('admin2', 'kody'))
  ),
  constraint test_account_expiry check (not is_test_account or expires_at is not null)
);

create index if not exists profiles_active_account_idx
  on public.profiles (account_code_normalized)
  where disabled_at is null;

alter table public.profiles enable row level security;
revoke all on public.profiles from anon, authenticated;
grant select (
  id, account_code, account_code_normalized, display_name, role, visual_preset,
  theme_color, background_color, button_color, is_test_account, expires_at,
  disabled_at, created_at
) on public.profiles to authenticated;
grant update (display_name, visual_preset, theme_color, background_color, button_color)
  on public.profiles to authenticated;

create policy "profiles_select_own_active"
  on public.profiles for select to authenticated
  using (
    id = (select auth.uid())
    and disabled_at is null
    and (expires_at is null or expires_at > now())
  );

create policy "profiles_update_own_active"
  on public.profiles for update to authenticated
  using (
    id = (select auth.uid())
    and disabled_at is null
    and (expires_at is null or expires_at > now())
  )
  with check (
    id = (select auth.uid())
    and disabled_at is null
    and (expires_at is null or expires_at > now())
  );

create or replace function public.create_koder_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  requested_code text;
  requested_name text;
  requested_role text;
begin
  requested_code := coalesce(new.raw_user_meta_data ->> 'account_code', 'pending-' || new.id::text);
  requested_name := coalesce(new.raw_user_meta_data ->> 'display_name', 'New KODER user');
  requested_role := case
    when new.raw_app_meta_data ->> 'koder_provisioned' = 'true'
      and lower(normalize(trim(requested_code), NFC)) = 'admin2'
      and new.raw_user_meta_data ->> 'provisioning_role' in ('admin2', 'owner')
      then new.raw_user_meta_data ->> 'provisioning_role'
    when new.raw_app_meta_data ->> 'koder_provisioned' = 'true'
      and lower(normalize(trim(requested_code), NFC)) = 'kody'
      and new.raw_user_meta_data ->> 'provisioning_role' in ('kody', 'owner')
      then new.raw_user_meta_data ->> 'provisioning_role'
    else 'user'
  end;

  insert into public.profiles (id, auth_email, account_code, display_name, role)
  values (new.id, new.email, requested_code, requested_name, requested_role);
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_koder on auth.users;
create trigger on_auth_user_created_koder
  after insert on auth.users
  for each row execute function public.create_koder_profile();

create table if not exists public.recovery_codes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  token_hash text not null,
  salt text not null,
  created_by uuid,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz,
  revoked_at timestamptz
);
create index if not exists recovery_codes_active_idx
  on public.recovery_codes (user_id, expires_at)
  where used_at is null and revoked_at is null;
alter table public.recovery_codes enable row level security;
revoke all on public.recovery_codes from anon, authenticated;

create or replace function public.store_recovery_code(
  p_user_id uuid,
  p_created_by uuid,
  p_token_hash text,
  p_salt text,
  p_expires_at timestamptz,
  p_rotate_existing boolean,
  p_actor_id uuid default null,
  p_actor_role text default null,
  p_action text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  active_count integer;
  new_id uuid;
begin
  perform 1 from auth.users where id = p_user_id for update;
  if not found then
    raise exception 'account unavailable';
  end if;

  if p_rotate_existing then
    update public.recovery_codes
    set revoked_at = now()
    where user_id = p_user_id
      and used_at is null
      and revoked_at is null;
  else
    select count(*) into active_count
    from public.recovery_codes
    where user_id = p_user_id
      and used_at is null
      and revoked_at is null
      and expires_at > now();
    if active_count >= 5 then
      raise exception 'active recovery code limit reached';
    end if;
  end if;

  insert into public.recovery_codes (user_id, token_hash, salt, created_by, expires_at)
  values (p_user_id, p_token_hash, p_salt, p_created_by, p_expires_at)
  returning id into new_id;
  if p_action is not null then
    if p_action not in ('recovery_code.created', 'recovery_code.rotated')
      or p_actor_id is null
      or p_actor_role not in ('kody', 'owner') then
      raise exception 'invalid recovery audit context';
    end if;
    insert into public.audit_events (
      actor_id, actor_role, action, target_id, target_account_code, details
    )
    select p_actor_id, p_actor_role, p_action, p_user_id, account_code,
      jsonb_build_object('recovery_code_id', new_id, 'shown_once', true)
    from public.profiles where id = p_user_id;
  end if;
  return new_id;
end;
$$;
revoke all on function public.store_recovery_code(uuid, uuid, text, text, timestamptz, boolean, uuid, text, text) from public, anon, authenticated;
grant execute on function public.store_recovery_code(uuid, uuid, text, text, timestamptz, boolean, uuid, text, text) to service_role;

create table if not exists public.audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid,
  actor_role text not null,
  action text not null,
  target_id uuid,
  target_account_code text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists audit_events_created_at_idx on public.audit_events (created_at desc);
alter table public.audit_events enable row level security;
revoke all on public.audit_events from anon, authenticated;

create or replace function public.revoke_recovery_code(
  p_user_id uuid,
  p_code_id uuid,
  p_actor_id uuid,
  p_actor_role text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  affected_user uuid;
begin
  if p_actor_role not in ('kody', 'owner') then
    raise exception 'invalid recovery audit context';
  end if;
  update public.recovery_codes
  set revoked_at = now()
  where id = p_code_id and user_id = p_user_id
    and used_at is null and revoked_at is null
  returning user_id into affected_user;
  if not found then return false; end if;

  insert into public.audit_events (
    actor_id, actor_role, action, target_id, target_account_code, details
  )
  select p_actor_id, p_actor_role, 'recovery_code.revoked', p_user_id, account_code,
    jsonb_build_object('recovery_code_id', p_code_id)
  from public.profiles where id = p_user_id;
  return true;
end;
$$;
revoke all on function public.revoke_recovery_code(uuid, uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.revoke_recovery_code(uuid, uuid, uuid, text) to service_role;

create or replace function public.promote_test_account(
  p_user_id uuid,
  p_role text,
  p_expires_at timestamptz,
  p_actor_id uuid,
  p_actor_role text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  updated_profile public.profiles%rowtype;
begin
  if p_actor_role not in ('admin2', 'owner')
    or p_role not in ('user', 'vip', 'moderator')
    or p_expires_at <= now()
    or p_expires_at > now() + interval '20 minutes' then
    raise exception 'invalid test account parameters';
  end if;

  update public.profiles
  set role = p_role, is_test_account = true, expires_at = p_expires_at
  where id = p_user_id
    and account_code like 'test-%'
    and role = 'user'
    and is_test_account = false
  returning * into updated_profile;
  if not found then raise exception 'test account unavailable'; end if;

  insert into public.audit_events (
    actor_id, actor_role, action, target_id, target_account_code, details
  ) values (
    p_actor_id, p_actor_role, 'test_account.created',
    updated_profile.id, updated_profile.account_code,
    jsonb_build_object('role', p_role, 'expires_at', p_expires_at, 'ttl_minutes', 20)
  );
  return jsonb_build_object(
    'id', updated_profile.id,
    'account_code', updated_profile.account_code,
    'display_name', updated_profile.display_name,
    'role', updated_profile.role,
    'is_test_account', updated_profile.is_test_account,
    'expires_at', updated_profile.expires_at
  );
end;
$$;
revoke all on function public.promote_test_account(uuid, text, timestamptz, uuid, text) from public, anon, authenticated;
grant execute on function public.promote_test_account(uuid, text, timestamptz, uuid, text) to service_role;

create table if not exists public.rate_limit_buckets (
  bucket_key text not null,
  window_start timestamptz not null,
  attempts integer not null check (attempts > 0),
  primary key (bucket_key, window_start)
);
alter table public.rate_limit_buckets enable row level security;
revoke all on public.rate_limit_buckets from anon, authenticated;

create or replace function public.consume_rate_limit(
  p_bucket_key text,
  p_limit integer,
  p_window_seconds integer
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  current_window timestamptz;
  current_attempts integer;
begin
  if length(p_bucket_key) < 16 or length(p_bucket_key) > 128
    or p_limit < 1 or p_window_seconds < 1 then
    raise exception 'invalid rate limit arguments';
  end if;

  current_window := to_timestamp(
    floor(extract(epoch from now()) / p_window_seconds) * p_window_seconds
  );

  insert into public.rate_limit_buckets (bucket_key, window_start, attempts)
  values (p_bucket_key, current_window, 1)
  on conflict (bucket_key, window_start)
  do update set attempts = public.rate_limit_buckets.attempts + 1
  returning attempts into current_attempts;

  return current_attempts <= p_limit;
end;
$$;
revoke all on function public.consume_rate_limit(text, integer, integer) from public, anon, authenticated;
grant execute on function public.consume_rate_limit(text, integer, integer) to service_role;

create or replace function public.consume_recovery_code(
  p_user_id uuid,
  p_code_id uuid,
  p_token_hash text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  matched boolean;
begin
  update public.recovery_codes
  set used_at = now()
  where id = p_code_id
    and user_id = p_user_id
    and token_hash = p_token_hash
    and used_at is null
    and revoked_at is null
    and expires_at > now();
  matched := found;
  if matched then
    insert into public.audit_events (
      actor_id, actor_role, action, target_id, target_account_code, details
    )
    select null, 'recovery', 'account.recovery_code_consumed', p_user_id, account_code,
      jsonb_build_object('recovery_code_id', p_code_id)
    from public.profiles where id = p_user_id;
  end if;
  return matched;
end;
$$;
revoke all on function public.consume_recovery_code(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_recovery_code(uuid, uuid, text) to service_role;

create or replace function public.revoke_user_sessions(p_user_id uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  delete from auth.sessions where user_id = p_user_id;
$$;
revoke all on function public.revoke_user_sessions(uuid) from public, anon, authenticated;
grant execute on function public.revoke_user_sessions(uuid) to service_role;

create table if not exists public.announcements (
  id smallint primary key default 1 check (id = 1),
  content text not null default '',
  updated_by uuid,
  updated_at timestamptz not null default now()
);
insert into public.announcements (id, content) values (1, '')
on conflict (id) do nothing;
alter table public.announcements enable row level security;
grant select on public.announcements to anon, authenticated;
create policy "announcements_are_public_read_only"
  on public.announcements for select to anon, authenticated using (true);
revoke insert, update, delete on public.announcements from anon, authenticated;
