-- أسطوانتي — غاز الطبخ: قاعدة بيانات الموزّعين
-- انسخ الملف كامل والصقه في Supabase ← SQL Editor ← Run
-- يعتمد على جدول app_admin ودالة _check_admin الموجودين من سُقيا (نفس رمز المدير)
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.gas_sellers (
  id          uuid primary key default gen_random_uuid(),
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  name        text not null check (char_length(name) between 2 and 60),
  phone       text not null unique check (phone ~ '^[0-9]{10,15}$'),
  areas       text[] not null check (cardinality(areas) between 1 and 80),
  prices      jsonb  not null,
  note        text check (char_length(note) <= 140),
  available   boolean not null default true,
  status      text not null default 'approved' check (status in ('pending','approved','blocked')),
  code_hash   text not null
);
create table if not exists public.gas_reports (
  id         bigserial primary key,
  seller_id  uuid references public.gas_sellers(id) on delete cascade,
  reason     text not null default '',
  created_at timestamptz not null default now()
);
alter table public.gas_sellers enable row level security;
alter table public.gas_reports enable row level security;
revoke all on public.gas_sellers, public.gas_reports from anon, authenticated;

-- الأسعار: لكل حجم سعر «تبديل» و/أو «جديدة» -------------------------------
create or replace function public._gas_prices(p jsonb) returns jsonb
language sql immutable set search_path = public as $$
  select coalesce(jsonb_object_agg(k, round((v #>> '{}')::numeric, 3)), '{}'::jsonb)
  from jsonb_each(coalesce(p, '{}'::jsonb)) as e(k, v)
  where k in ('small_refill','small_new','medium_refill','medium_new','large_refill','large_new')
    and jsonb_typeof(v) = 'number' and (v #>> '{}')::numeric > 0 and (v #>> '{}')::numeric < 500
$$;

create or replace function public._gas_seller(p_phone text, p_code text) returns public.gas_sellers
language plpgsql security definer set search_path = public, extensions as $$
declare d gas_sellers;
begin
  select * into d from gas_sellers where phone = p_phone;
  if d.id is null or d.code_hash <> crypt(upper(coalesce(p_code,'')), d.code_hash) then
    perform pg_sleep(1);
    raise exception 'الرقم أو رمز الدخول غلط';
  end if;
  return d;
end $$;

-- عام: قائمة الموزّعين ---------------------------------------------------
create or replace function public.gas_list()
returns table(id uuid, name text, phone text, areas text[], prices jsonb, note text, available boolean)
language sql stable security definer set search_path = public as $$
  select id, name, phone, areas, prices, note, available
  from gas_sellers where status = 'approved' order by available desc, created_at
$$;

-- موزّع: تسجيل (يرجع رمز دخول يظهر مرة وحدة) -------------------------------
create or replace function public.gas_register(p_name text, p_phone text, p_areas text[], p_prices jsonb, p_note text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare v_code text; v_prices jsonb := _gas_prices(p_prices);
begin
  if exists (select 1 from gas_sellers where phone = p_phone) then
    raise exception 'هذا الرقم مسجّل من قبل — ادخل برمز الدخول حقك';
  end if;
  if (select count(*) from gas_sellers where created_at > now() - interval '1 hour') > 30 then
    raise exception 'ضغط تسجيلات كثير، حاول بعد شوي';
  end if;
  if v_prices = '{}'::jsonb then raise exception 'اكتب سعر حجم واحد على الأقل'; end if;
  v_code := upper(substr(encode(gen_random_bytes(6), 'hex'), 1, 8));
  insert into gas_sellers(name, phone, areas, prices, note, code_hash)
  values (trim(p_name), p_phone, p_areas, v_prices, nullif(trim(p_note), ''), crypt(v_code, gen_salt('bf')));
  return json_build_object('code', v_code);
end $$;

create or replace function public.gas_get(p_phone text, p_code text)
returns json language plpgsql security definer set search_path = public as $$
declare d gas_sellers := _gas_seller(p_phone, p_code);
begin
  return json_build_object('name', d.name, 'phone', d.phone, 'areas', d.areas,
    'prices', d.prices, 'note', d.note, 'available', d.available, 'status', d.status);
end $$;

create or replace function public.gas_update(p_phone text, p_code text, p_name text, p_areas text[], p_prices jsonb, p_note text, p_available boolean)
returns json language plpgsql security definer set search_path = public as $$
declare d gas_sellers := _gas_seller(p_phone, p_code); v_prices jsonb := _gas_prices(p_prices);
begin
  if v_prices = '{}'::jsonb then raise exception 'اكتب سعر حجم واحد على الأقل'; end if;
  update gas_sellers set name = trim(p_name), areas = p_areas, prices = v_prices,
    note = nullif(trim(p_note), ''), available = p_available, updated_at = now()
  where id = d.id;
  return gas_get(p_phone, p_code);
end $$;

create or replace function public.gas_set_available(p_phone text, p_code text, p_available boolean)
returns json language plpgsql security definer set search_path = public as $$
declare d gas_sellers := _gas_seller(p_phone, p_code);
begin
  update gas_sellers set available = p_available, updated_at = now() where id = d.id;
  return gas_get(p_phone, p_code);
end $$;

create or replace function public.gas_delete(p_phone text, p_code text)
returns json language plpgsql security definer set search_path = public as $$
declare d gas_sellers := _gas_seller(p_phone, p_code);
begin
  delete from gas_sellers where id = d.id;
  return json_build_object('ok', true);
end $$;

-- بلاغات الزبائن (تشوفها من Table Editor ← gas_reports أو لوحة الإدارة) ----------
create or replace function public.gas_report(p_id uuid, p_reason text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from gas_reports where created_at > now() - interval '1 hour') > 60 then
    raise exception 'بلاغات كثيرة، حاول بعد شوي';
  end if;
  insert into gas_reports(seller_id, reason) values (p_id, left(coalesce(p_reason, ''), 500));
end $$;

-- الإدارة (نفس رمز مدير سُقيا) ------------------------------------------------
create or replace function public.gas_admin_list(p_pass text)
returns table(id uuid, created_at timestamptz, name text, phone text, areas text[], prices jsonb, note text, available boolean, status text, reports bigint)
language plpgsql security definer set search_path = public as $$
begin
  perform _check_admin(p_pass);
  return query select d.id, d.created_at, d.name, d.phone, d.areas, d.prices, d.note, d.available, d.status,
      (select count(*) from gas_reports r where r.seller_id = d.id)
    from gas_sellers d order by (d.status = 'pending') desc, d.created_at desc;
end $$;

create or replace function public.gas_admin_set_status(p_pass text, p_id uuid, p_status text)
returns void language plpgsql security definer set search_path = public as $$
begin
  perform _check_admin(p_pass);
  if p_status not in ('pending','approved','blocked') then raise exception 'حالة غير صحيحة'; end if;
  update gas_sellers set status = p_status, updated_at = now() where id = p_id;
end $$;

create or replace function public.gas_admin_delete(p_pass text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  perform _check_admin(p_pass);
  delete from gas_sellers where id = p_id;
end $$;

-- الصلاحيات ------------------------------------------------------------------
revoke all on function public._gas_prices(jsonb), public._gas_seller(text, text) from public, anon, authenticated;
grant execute on function
  public.gas_list(),
  public.gas_register(text, text, text[], jsonb, text),
  public.gas_get(text, text),
  public.gas_update(text, text, text, text[], jsonb, text, boolean),
  public.gas_set_available(text, text, boolean),
  public.gas_delete(text, text),
  public.gas_report(uuid, text),
  public.gas_admin_list(text), public.gas_admin_set_status(text, uuid, text), public.gas_admin_delete(text, uuid)
to anon, authenticated;
