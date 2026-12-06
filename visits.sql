-- Residence – rejestr wejść (kto, kiedy, jak długo, IP)
-- Supabase → SQL Editor → New query → wklej całość → Run (jednorazowo)

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.visits (
  sid        uuid primary key,
  project    text not null,
  started_at timestamptz not null default now(),
  last_seen  timestamptz not null default now(),
  active_s   int  not null default 0,      -- czas aktywny (karta widoczna), sekundy
  pings      int  not null default 0,
  ip         text,
  ua         text,
  device     text,
  screen     text,
  lang       text,
  tz         text,
  referrer   text,
  name       text,
  rooms      text[] not null default '{}'
);
create index if not exists visits_project_started on public.visits (project, started_at desc);

create table if not exists public.visit_fails (
  id      bigserial primary key,
  project text not null,
  at      timestamptz not null default now(),
  ip      text,
  ua      text
);
create index if not exists visit_fails_project_at on public.visit_fails (project, at desc);

-- Tabele zamknięte: klucz publiczny NIE może ich czytać ani zmieniać bezpośrednio.
alter table public.visits enable row level security;
alter table public.visit_fails enable row level security;
revoke all on public.visits, public.visit_fails from anon, authenticated;

-- IP odwiedzającego z nagłówków żądania (ustawia serwer Supabase, nie przeglądarka)
create or replace function public.res_req_ip() returns text
language sql stable as $$
  select nullif(trim(coalesce(
    current_setting('request.headers', true)::json->>'cf-connecting-ip',
    split_part(current_setting('request.headers', true)::json->>'x-forwarded-for', ',', 1),
    current_setting('request.headers', true)::json->>'x-real-ip')), '')
$$;

-- Zapis / odświeżenie wizyty (wywołuje strona co ~30 s)
create or replace function public.visit_ping(
  p_sid uuid, p_project text, p_active int, p_room text,
  p_ua text, p_device text, p_screen text, p_lang text, p_tz text, p_ref text, p_name text)
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into visits (sid, project, ip, ua, device, screen, lang, tz, referrer, name, rooms, active_s, pings)
  values (p_sid, left(p_project, 40), res_req_ip(), left(p_ua, 300), left(p_device, 30), left(p_screen, 20),
          left(p_lang, 20), left(p_tz, 60), left(p_ref, 300), nullif(left(p_name, 60), ''),
          case when coalesce(p_room, '') = '' then '{}'::text[] else array[left(p_room, 40)] end,
          greatest(0, least(coalesce(p_active, 0), 86400)), 1)
  on conflict (sid) do update set
    last_seen = now(),
    active_s  = greatest(visits.active_s, least(coalesce(excluded.active_s, 0), 86400)),
    pings     = visits.pings + 1,
    name      = coalesce(excluded.name, visits.name),
    rooms     = case when coalesce(p_room, '') = '' or left(p_room, 40) = any(visits.rooms) then visits.rooms
                     else array_append(visits.rooms, left(p_room, 40)) end;
end $$;

-- Nieudana próba hasła na stronie logowania
create or replace function public.visit_fail(p_project text, p_ua text)
returns void language sql security definer set search_path = public as $$
  insert into visit_fails (project, ip, ua) values (left(p_project, 40), res_req_ip(), left(p_ua, 300));
$$;

-- Odczyt dla panelu – tylko z hasłem (sprawdzanym w bazie)
create or replace function public.visits_admin(p_pw text, p_project text, p_limit int default 1000)
returns setof public.visits language plpgsql security definer set search_path = public, extensions as $$
begin
  if encode(extensions.digest(coalesce(p_pw, ''), 'sha256'), 'hex') <> '5ec4d61ecb4a1cec08d3096c31efaac50483d4663eb8434057c4e17e2589eba4' then
    raise exception 'denied';
  end if;
  return query select * from visits where project = p_project order by started_at desc limit least(coalesce(p_limit, 1000), 5000);
end $$;

create or replace function public.visit_fails_admin(p_pw text, p_project text, p_limit int default 300)
returns setof public.visit_fails language plpgsql security definer set search_path = public, extensions as $$
begin
  if encode(extensions.digest(coalesce(p_pw, ''), 'sha256'), 'hex') <> '5ec4d61ecb4a1cec08d3096c31efaac50483d4663eb8434057c4e17e2589eba4' then
    raise exception 'denied';
  end if;
  return query select * from visit_fails where project = p_project order by at desc limit least(coalesce(p_limit, 300), 2000);
end $$;

revoke all on function public.res_req_ip() from public, anon, authenticated;
revoke all on function public.visit_ping(uuid, text, int, text, text, text, text, text, text, text, text) from public;
revoke all on function public.visit_fail(text, text) from public;
revoke all on function public.visits_admin(text, text, int) from public;
revoke all on function public.visit_fails_admin(text, text, int) from public;
grant execute on function public.visit_ping(uuid, text, int, text, text, text, text, text, text, text, text) to anon, authenticated;
grant execute on function public.visit_fail(text, text) to anon, authenticated;
grant execute on function public.visits_admin(text, text, int) to anon, authenticated;
grant execute on function public.visit_fails_admin(text, text, int) to anon, authenticated;

notify pgrst, 'reload schema';

-- ===== 2026-12-05: kilka haseł – zapis, którym hasłem ktoś wszedł =====
alter table public.visits add column if not exists pass_label text;
drop function if exists public.visit_ping(uuid, text, int, text, text, text, text, text, text, text, text);
create or replace function public.visit_ping(
  p_sid uuid, p_project text, p_active int, p_room text,
  p_ua text, p_device text, p_screen text, p_lang text, p_tz text, p_ref text, p_name text, p_label text default null)
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into visits (sid, project, ip, ua, device, screen, lang, tz, referrer, name, rooms, active_s, pings, pass_label)
  values (p_sid, left(p_project, 40), res_req_ip(), left(p_ua, 300), left(p_device, 30), left(p_screen, 20),
          left(p_lang, 20), left(p_tz, 60), left(p_ref, 300), nullif(left(p_name, 60), ''),
          case when coalesce(p_room, '') = '' then '{}'::text[] else array[left(p_room, 40)] end,
          greatest(0, least(coalesce(p_active, 0), 86400)), 1, nullif(left(p_label, 60), ''))
  on conflict (sid) do update set
    last_seen = now(), active_s = greatest(visits.active_s, least(coalesce(excluded.active_s, 0), 86400)),
    pings = visits.pings + 1, name = coalesce(excluded.name, visits.name), pass_label = coalesce(excluded.pass_label, visits.pass_label),
    rooms = case when coalesce(p_room, '') = '' or left(p_room, 40) = any(visits.rooms) then visits.rooms else array_append(visits.rooms, left(p_room, 40)) end;
end $$;
revoke all on function public.visit_ping(uuid, text, int, text, text, text, text, text, text, text, text, text) from public;
grant execute on function public.visit_ping(uuid, text, int, text, text, text, text, text, text, text, text, text) to anon, authenticated;
notify pgrst, 'reload schema';
