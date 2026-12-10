-- Seal schema. RLS on every table; clients read only their own rows; only the scan
-- function (service role) writes. board = public totals, written only by a trigger.

create table public.projects (
  id          bigint generated always as identity primary key,
  owner       uuid not null references auth.users(id) on delete cascade default auth.uid(),
  project_ref text not null check (project_ref ~ '^[a-z0-9]{20}$'),
  proof_code  text not null,
  verified_at timestamptz,
  created_at  timestamptz not null default now(),
  unique (owner, project_ref)
);

create table public.scans (
  id             bigint generated always as identity primary key,
  owner          uuid not null references auth.users(id) on delete cascade,
  project_id     bigint references public.projects(id) on delete cascade,
  project_ref    text not null,
  verdict        text not null check (verdict in ('RED','GREEN')),
  tables_scanned int  not null default 0,
  leaks_found    int  not null default 0,
  created_at     timestamptz not null default now()
);
create index scans_owner_time on public.scans (owner, created_at desc);

create table public.findings (
  id        bigint generated always as identity primary key,
  owner     uuid not null references auth.users(id) on delete cascade,
  scan_id   bigint not null references public.scans(id) on delete cascade,
  kind      text not null,
  target    text not null,
  status    text not null,
  row_count bigint not null default 0,
  severity  text not null,
  fix_text  text
);

-- every scan request (proven or not) - rate limit counts these, so failed proofs cost too
create table public.attempts (
  id         bigint generated always as identity primary key,
  owner      uuid not null references auth.users(id) on delete cascade,
  action     text not null,
  created_at timestamptz not null default now()
);
create index attempts_owner_time on public.attempts (owner, created_at desc);

create table public.board (
  id           int primary key check (id = 1),
  apps_scanned int not null default 0,
  leaks_found  int not null default 0,
  fixed        int not null default 0,
  updated_at   timestamptz not null default now()
);
insert into public.board (id) values (1);

alter table public.projects enable row level security;
alter table public.scans    enable row level security;
alter table public.findings enable row level security;
alter table public.attempts enable row level security;
alter table public.board    enable row level security;

create policy projects_owner_read on public.projects for select to authenticated using (owner = (select auth.uid()));
create policy scans_owner_read    on public.scans    for select to authenticated using (owner = (select auth.uid()));
create policy findings_owner_read on public.findings for select to authenticated using (owner = (select auth.uid()));
create policy attempts_owner_read on public.attempts for select to authenticated using (owner = (select auth.uid()));
create policy board_public_read   on public.board    for select to anon, authenticated using (true);

-- Data API: new tables are not auto-exposed on this project, so grant exactly what is needed.
revoke all on public.projects, public.scans, public.findings, public.attempts, public.board from anon, authenticated;
grant select on public.projects, public.scans, public.findings, public.attempts to authenticated;
grant select on public.board to anon, authenticated;
grant all on public.projects, public.scans, public.findings, public.attempts, public.board to service_role;

-- board totals: distinct apps scanned, apps whose latest scan is RED, apps that went RED -> GREEN
create or replace function public.refresh_board() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  update public.board b set
    apps_scanned = (select count(distinct (s.owner, s.project_ref)) from public.scans s),
    leaks_found  = (select coalesce(sum(s.leaks_found),0) from (
                      select distinct on (owner, project_ref) leaks_found
                      from public.scans order by owner, project_ref, created_at desc) s),
    fixed        = (select count(*) from (
                      select owner, project_ref
                      from public.scans
                      group by owner, project_ref
                      having bool_or(verdict = 'RED')
                         and (array_agg(verdict order by created_at desc))[1] = 'GREEN') f),
    updated_at   = now()
  where b.id = 1;
  return null;
end $$;
revoke all on function public.refresh_board() from public, anon, authenticated;

create trigger scans_refresh_board after insert on public.scans
for each statement execute function public.refresh_board();

alter publication supabase_realtime add table public.board;
