-- Dedicated Classroom Noticeboard database. Apply only to the dedicated project.
begin;
create schema if not exists notice_private;
revoke all on schema notice_private from public;
grant usage on schema notice_private to authenticated;
create table public.class_invites (
 email text primary key check(email=lower(trim(email)) and length(email)<255),
 created_at timestamptz not null default now()
);
create table public.class_members (
 id uuid primary key references auth.users(id) on delete cascade,
 role text not null default 'student' check(role in ('admin','student')),
 active boolean not null default true
);
create unique index one_class_admin on public.class_members(role) where role='admin';
create table public.class_profiles (
 id uuid primary key references public.class_members on delete cascade,
 username text not null unique check(username ~ '^[a-zA-Z0-9_]{3,24}$'),
 avatar text not null default '🌱' check(avatar in ('🌱','🐱','🐶','🐼','🐸','🦊','🐙','⭐','🌈','🍉','🚀','🎨')),
 created_at timestamptz not null default now()
);
create table public.class_posts (
 id bigint generated always as identity primary key,
 author uuid not null references public.class_profiles on delete cascade default auth.uid(),
 body text not null check(length(trim(body)) between 1 and 1500),
 pinned boolean not null default false,
 created_at timestamptz not null default now()
);
create table public.class_comments (
 id bigint generated always as identity primary key,
 post_id bigint not null references public.class_posts on delete cascade,
 author uuid not null references public.class_profiles on delete cascade default auth.uid(),
 body text not null check(length(trim(body)) between 1 and 500),
 created_at timestamptz not null default now()
);
create table public.class_reactions (
 post_id bigint references public.class_posts on delete cascade,
 author uuid references public.class_profiles on delete cascade default auth.uid(),
 emoji text check(emoji in ('❤️','😂','👍','🎉','🔥','✨')),
 primary key(post_id,author,emoji)
);
create table public.class_reports (
 id bigint generated always as identity primary key,
 post_id bigint references public.class_posts on delete cascade,
 comment_id bigint references public.class_comments on delete cascade,
 reporter uuid not null references public.class_profiles on delete cascade default auth.uid(),
 reason text not null check(length(trim(reason)) between 1 and 300),
 resolved boolean not null default false,
 created_at timestamptz not null default now(),
 check(num_nonnulls(post_id,comment_id)=1)
);
create unique index class_username_lower on public.class_profiles(lower(username));
create index on public.class_comments(post_id);
create index on public.class_posts(created_at desc);
create index on public.class_reports(resolved);
-- These helpers look only at the current caller; no arbitrary user input.
create function notice_private.is_member() returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.class_members where id=auth.uid() and active)
$$;
create function notice_private.is_admin() returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.class_members where id=auth.uid() and active and role='admin')
$$;
create function notice_private.join_class() returns boolean language plpgsql security definer set search_path='' as $$
declare em text; uid uuid := auth.uid(); newrole text;
begin
 if uid is null then return false; end if;
 select lower(email) into em from auth.users where id=uid and email_confirmed_at is not null;
 if em is null then return false; end if;
 -- The allowlist is initially seeded with only the reserved administrator email.
 -- Serialize joining so two concurrent first logins cannot both become admin.
 lock table public.class_members in share row exclusive mode;
 if exists(select 1 from public.class_members where id=uid) then
   return notice_private.is_member();
 end if;
 if not exists(select 1 from public.class_invites where email=em) then return false; end if;
 newrole := case when exists(select 1 from public.class_members where role='admin') then 'student' else 'admin' end;
 insert into public.class_members(id,role) values(uid,newrole);
 insert into public.class_profiles(id,username) values(uid,'student_'||left(replace(uid::text,'-',''),16));
 return true;
end $$;
create function public.class_join() returns boolean language sql security invoker set search_path='' as $$select notice_private.join_class()$$;
revoke execute on all functions in schema notice_private from public,anon;
grant execute on all functions in schema notice_private to authenticated;
revoke execute on function public.class_join() from public,anon;
grant execute on function public.class_join() to authenticated;
alter table public.class_invites enable row level security;
alter table public.class_members enable row level security;
alter table public.class_profiles enable row level security;
alter table public.class_posts enable row level security;
alter table public.class_comments enable row level security;
alter table public.class_reactions enable row level security;
alter table public.class_reports enable row level security;
create policy invite_admin on public.class_invites for all to authenticated using ((select notice_private.is_admin())) with check ((select notice_private.is_admin()));
create policy member_read on public.class_members for select to authenticated using (id=auth.uid() or (select notice_private.is_admin()));
create policy member_admin on public.class_members for update to authenticated using ((select notice_private.is_admin()) and role='student') with check ((select notice_private.is_admin()) and role='student');
create policy profile_read on public.class_profiles for select to authenticated using ((select notice_private.is_member()));
create policy profile_edit on public.class_profiles for update to authenticated using ((select notice_private.is_member()) and id=auth.uid()) with check ((select notice_private.is_member()) and id=auth.uid());
create policy post_read on public.class_posts for select to authenticated using ((select notice_private.is_member()));
create policy post_create on public.class_posts for insert to authenticated with check ((select notice_private.is_member()) and author=auth.uid() and not pinned);
create policy post_delete on public.class_posts for delete to authenticated using ((select notice_private.is_member()) and (author=auth.uid() or (select notice_private.is_admin())));
create policy post_pin on public.class_posts for update to authenticated using ((select notice_private.is_admin())) with check ((select notice_private.is_admin()));
create policy comment_read on public.class_comments for select to authenticated using ((select notice_private.is_member()));
create policy comment_create on public.class_comments for insert to authenticated with check ((select notice_private.is_member()) and author=auth.uid());
create policy comment_delete on public.class_comments for delete to authenticated using ((select notice_private.is_member()) and (author=auth.uid() or (select notice_private.is_admin())));
create policy reaction_read on public.class_reactions for select to authenticated using ((select notice_private.is_member()));
create policy reaction_create on public.class_reactions for insert to authenticated with check ((select notice_private.is_member()) and author=auth.uid());
create policy reaction_delete on public.class_reactions for delete to authenticated using ((select notice_private.is_member()) and author=auth.uid());
create policy report_create on public.class_reports for insert to authenticated with check ((select notice_private.is_member()) and reporter=auth.uid() and not resolved);
create policy report_read on public.class_reports for select to authenticated using ((select notice_private.is_member()) and (reporter=auth.uid() or (select notice_private.is_admin())));
create policy report_resolve on public.class_reports for update to authenticated using ((select notice_private.is_admin())) with check ((select notice_private.is_admin()));
revoke all on public.class_invites,public.class_members,public.class_profiles,public.class_posts,public.class_comments,public.class_reactions,public.class_reports from anon,authenticated;
grant select,insert,delete on public.class_invites to authenticated;
grant select,update(active) on public.class_members to authenticated;
grant select,update(username,avatar) on public.class_profiles to authenticated;
grant select,delete,insert(body),update(pinned) on public.class_posts to authenticated;
grant select,delete,insert(post_id,body) on public.class_comments to authenticated;
grant select,delete,insert(post_id,emoji) on public.class_reactions to authenticated;
grant select,insert(post_id,comment_id,reason),update(resolved) on public.class_reports to authenticated;
grant usage on sequence public.class_posts_id_seq,public.class_comments_id_seq,public.class_reports_id_seq to authenticated;
-- Only allow registered email addresses to create Auth users in this dedicated project.
create function notice_private.guard_signup() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.email is null or not exists(select 1 from public.class_invites where email=lower(new.email)) then
   raise exception 'Class invitation required';
 end if;
 return new;
end $$;
revoke execute on function notice_private.guard_signup() from public,anon,authenticated;
create trigger classroom_signup_guard before insert on auth.users for each row execute function notice_private.guard_signup();
commit;
