create or replace function notice_private.join_class() returns boolean language plpgsql security definer set search_path='' as $$
declare em text; uid uuid := auth.uid(); newrole text;
begin
 if uid is null then return false; end if;
 select lower(email) into em from auth.users where id=uid and email_confirmed_at is not null;
 if em is null then return false; end if;
 lock table public.class_members in share row exclusive mode;
 if exists(select 1 from public.class_members where id=uid) then return notice_private.is_member(); end if;
 if not exists(select 1 from public.class_invites where email=em) then return false; end if;
 newrole := case when exists(select 1 from public.class_members where role='admin') then 'student' else 'admin' end;
 insert into public.class_members(id,role) values(uid,newrole);
 loop
  insert into public.class_profiles(id,username) values(uid,'student_'||left(replace(gen_random_uuid()::text,'-',''),16)) on conflict do nothing;
  exit when found;
 end loop;
 return true;
end $$;