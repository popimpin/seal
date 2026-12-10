-- seal-demo: the stage target. FAKE rows only. One leaky table, one sealed table.
create table public.guestbook (id int generated always as identity primary key, name text, email text, note text);
insert into public.guestbook (name, email, note) values
 ('Ada Example','ada@example.com','fake row 1'),('Bo Sample','bo@example.com','fake row 2'),
 ('Cy Testcase','cy@example.com','fake row 3'),('Di Dummy','di@example.com','fake row 4');
grant select on public.guestbook to anon, authenticated;   -- RLS OFF: anyone with the public key can read it

create table public.orders (id int generated always as identity primary key, user_id uuid, total numeric);
insert into public.orders (user_id, total) values (gen_random_uuid(), 42), (gen_random_uuid(), 17);
alter table public.orders enable row level security;          -- sealed: no policy = visitors see nothing
grant select on public.orders to anon, authenticated;
