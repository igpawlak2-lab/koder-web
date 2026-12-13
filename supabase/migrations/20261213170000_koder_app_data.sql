create table if not exists public.user_data (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  history jsonb not null default '[]'::jsonb check (jsonb_typeof(history) = 'array'),
  notepad text not null default '' check (length(notepad) <= 5000),
  updated_at timestamptz not null default now()
);
alter table public.user_data enable row level security;
revoke all on public.user_data from anon, authenticated;

create table if not exists public.community_comments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  author_name text not null,
  body text not null check (length(trim(body)) between 1 and 500),
  created_at timestamptz not null default now(),
  deleted_at timestamptz
);
create index if not exists community_comments_created_idx
  on public.community_comments (created_at desc) where deleted_at is null;
alter table public.community_comments enable row level security;
revoke all on public.community_comments from anon, authenticated;
grant select on public.community_comments to anon, authenticated;
create policy "community_comments_public_read"
  on public.community_comments for select to anon, authenticated
  using (deleted_at is null);

create table if not exists public.community_likes (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.community_likes enable row level security;
revoke all on public.community_likes from anon, authenticated;

create table if not exists public.support_threads (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'open' check (status in ('open', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists support_threads_open_idx
  on public.support_threads (updated_at desc) where status = 'open';
alter table public.support_threads enable row level security;
revoke all on public.support_threads from anon, authenticated;

create table if not exists public.support_messages (
  id uuid primary key default gen_random_uuid(),
  thread_id uuid not null references public.support_threads(id) on delete cascade,
  author_id uuid not null references public.profiles(id) on delete cascade,
  author_name text not null,
  author_role text not null,
  body text not null check (length(trim(body)) between 1 and 4000),
  created_at timestamptz not null default now()
);
create index if not exists support_messages_thread_created_idx
  on public.support_messages (thread_id, created_at);
alter table public.support_messages enable row level security;
revoke all on public.support_messages from anon, authenticated;

create table if not exists public.staff_messages (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references public.profiles(id) on delete cascade,
  author_name text not null,
  author_role text not null,
  body text not null check (length(trim(body)) between 1 and 2000),
  created_at timestamptz not null default now()
);
create index if not exists staff_messages_created_idx
  on public.staff_messages (created_at);
alter table public.staff_messages enable row level security;
revoke all on public.staff_messages from anon, authenticated;

create or replace function public.toggle_community_like(p_user_id uuid)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if exists (select 1 from public.community_likes where user_id = p_user_id) then
    delete from public.community_likes where user_id = p_user_id;
    return false;
  end if;
  insert into public.community_likes (user_id) values (p_user_id);
  return true;
end;
$$;
revoke all on function public.toggle_community_like(uuid) from public, anon, authenticated;
grant execute on function public.toggle_community_like(uuid) to service_role;

create or replace function public.community_like_count()
returns bigint
language sql
stable
security definer
set search_path = ''
as $$
  select count(*) from public.community_likes;
$$;
revoke all on function public.community_like_count() from public;
grant execute on function public.community_like_count() to anon, authenticated;
