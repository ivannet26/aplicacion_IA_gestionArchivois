-- PROPÓSITO: habilita permisos de acceso al dashboard por módulo y por rol.
-- CREA: module_permissions (catálogo) y role_module_permissions (asignaciones).
-- INICIALIZA: conserva los módulos de trabajo existentes para los roles actuales;
-- deja Solicitudes de acceso e Historial solo para super_admin al inicio.
-- FUNCIONES: permite configurar los módulos de cada rol y sustituye las funciones
-- de aprobar/rechazar para validar el permiso solicitudes.
-- SEGURIDAD: tablas y funciones quedan reservadas a service_role/super_admin.
-- ORDEN: aplicar después de 004 y antes de 006.
create table if not exists public.module_permissions (
  module_key text primary key,
  label text not null
);

create table if not exists public.role_module_permissions (
  role_id uuid not null references public.roles(id) on delete cascade,
  module_key text not null references public.module_permissions(module_key) on delete cascade,
  assigned_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  primary key (role_id, module_key)
);

alter table public.module_permissions enable row level security;
alter table public.role_module_permissions enable row level security;
revoke all on public.module_permissions, public.role_module_permissions from public, anon, authenticated;
grant select, insert, update, delete on public.module_permissions, public.role_module_permissions to service_role;

insert into public.module_permissions (module_key, label) values
  ('inicio', 'Inicio'),
  ('proyectos', 'Mis proyectos'),
  ('documentos', 'Documentos'),
  ('workspace', 'Workspace local'),
  ('solicitudes', 'Solicitudes de acceso'),
  ('asistente', 'Capri'),
  ('herramientas', 'Herramientas'),
  ('historial', 'Historial y auditoría'),
  ('configuracion', 'Configuración'),
  ('perfil', 'Perfil personal')
on conflict (module_key) do update set label = excluded.label;

-- Backwards-compatible baseline: regular roles keep ordinary workspace
-- access. Request management and audit history are initially super-admin only.
insert into public.role_module_permissions (role_id, module_key)
select r.id, mp.module_key
  from public.roles r
 cross join public.module_permissions mp
 where r.name = 'super_admin'
    or mp.module_key not in ('solicitudes', 'historial')
on conflict (role_id, module_key) do nothing;

create or replace function public.admin_set_role_modules(
  p_role_name text,
  p_reviewer_id uuid,
  p_module_keys text[]
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_role_id uuid;
  v_reviewer_status text;
  v_module_keys text[];
begin
  select p.status into v_reviewer_status
    from public.profiles p where p.id = p_reviewer_id;

  if v_reviewer_status is distinct from 'active'
     or not exists (
       select 1 from public.user_roles ur
       join public.roles r on r.id = ur.role_id
       where ur.user_id = p_reviewer_id and r.name = 'super_admin'
     ) then
    raise exception using errcode = '42501', message = 'active super_admin required';
  end if;

  if p_role_name = 'super_admin' then
    raise exception using errcode = '42501', message = 'super_admin role is immutable';
  end if;

  select r.id into v_role_id from public.roles r where r.name = p_role_name;
  if v_role_id is null then
    raise exception using errcode = 'P0002', message = 'role not found';
  end if;

  v_module_keys := array(
    select distinct requested.module_key
      from unnest(coalesce(p_module_keys, array[]::text[])
                  || array['inicio', 'perfil']::text[]) requested(module_key)
     order by requested.module_key
  );

  if array_length(v_module_keys, 1) > 20 then
    raise exception using errcode = '22023', message = 'too many modules';
  end if;
  if exists (
    select 1 from unnest(v_module_keys) requested(module_key)
    left join public.module_permissions mp on mp.module_key = requested.module_key
    where mp.module_key is null
  ) then
    raise exception using errcode = 'P0001', message = 'unknown module';
  end if;

  delete from public.role_module_permissions rmp
   where rmp.role_id = v_role_id;

  insert into public.role_module_permissions (role_id, module_key, assigned_by)
  select v_role_id, requested.module_key, p_reviewer_id
    from unnest(v_module_keys) as requested(module_key);
end;
$$;

create or replace function public.admin_approve_access_request(
  p_request_id uuid,
  p_reviewer_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid;
  v_request_status text;
  v_reviewer_status text;
  v_role_id uuid;
begin
  select p.status into v_reviewer_status
    from public.profiles p where p.id = p_reviewer_id;
  if v_reviewer_status is distinct from 'active'
     or not exists (
       select 1 from public.user_roles ur
       join public.role_module_permissions rmp on rmp.role_id = ur.role_id
       where ur.user_id = p_reviewer_id and rmp.module_key = 'solicitudes'
     ) then
    raise exception using errcode = '42501', message = 'active request manager required';
  end if;

  select ar.user_id, ar.status into v_user_id, v_request_status
    from public.access_requests ar where ar.id = p_request_id for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'access request not found';
  end if;
  if v_request_status <> 'pending' then
    raise exception using errcode = 'P0001', message = 'access request not pending';
  end if;

  select r.id into v_role_id from public.roles r where r.name = 'viewer';
  if v_role_id is null then
    raise exception using errcode = 'P0001', message = 'viewer role missing';
  end if;
  update public.profiles
     set status = 'active', approved_by = p_reviewer_id, approved_at = now()
   where id = v_user_id;
  if not found then
    raise exception using errcode = 'P0002', message = 'profile not found';
  end if;
  insert into public.user_roles (user_id, role_id, assigned_by)
  select v_user_id, v_role_id, p_reviewer_id
   where not exists (
     select 1 from public.user_roles ur where ur.user_id = v_user_id and ur.role_id = v_role_id
   );
  update public.access_requests
     set status = 'approved', reviewed_by = p_reviewer_id, reviewed_at = now(), rejection_reason = null
   where id = p_request_id;
  return jsonb_build_object('request_id', p_request_id, 'user_id', v_user_id, 'status', 'approved', 'role', 'viewer');
end;
$$;

create or replace function public.admin_reject_access_request(
  p_request_id uuid,
  p_reviewer_id uuid,
  p_reason text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid;
  v_request_status text;
  v_profile_status text;
  v_reviewer_status text;
begin
  if p_reason is null or length(btrim(p_reason)) < 3 or length(btrim(p_reason)) > 500 then
    raise exception using errcode = '22023', message = 'rejection reason must be 3 to 500 characters';
  end if;
  select p.status into v_reviewer_status
    from public.profiles p where p.id = p_reviewer_id;
  if v_reviewer_status is distinct from 'active'
     or not exists (
       select 1 from public.user_roles ur
       join public.role_module_permissions rmp on rmp.role_id = ur.role_id
       where ur.user_id = p_reviewer_id and rmp.module_key = 'solicitudes'
     ) then
    raise exception using errcode = '42501', message = 'active request manager required';
  end if;

  select ar.user_id, ar.status into v_user_id, v_request_status
    from public.access_requests ar where ar.id = p_request_id for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'access request not found';
  end if;
  if v_request_status <> 'pending' then
    raise exception using errcode = 'P0001', message = 'access request not pending';
  end if;
  select p.status into v_profile_status
    from public.profiles p where p.id = v_user_id for update;
  if v_profile_status is distinct from 'pending_approval' then
    raise exception using errcode = 'P0001', message = 'profile is not pending';
  end if;
  update public.profiles set status = 'rejected' where id = v_user_id;
  update public.access_requests
     set status = 'rejected', reviewed_by = p_reviewer_id, reviewed_at = now(), rejection_reason = btrim(p_reason)
   where id = p_request_id;
  return jsonb_build_object('request_id', p_request_id, 'user_id', v_user_id, 'status', 'rejected');
end;
$$;

revoke all on function public.admin_set_role_modules(text, uuid, text[]) from public, anon, authenticated;
revoke all on function public.admin_approve_access_request(uuid, uuid) from public, anon, authenticated;
revoke all on function public.admin_reject_access_request(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.admin_set_role_modules(text, uuid, text[]) to service_role;
grant execute on function public.admin_approve_access_request(uuid, uuid) to service_role;
grant execute on function public.admin_reject_access_request(uuid, uuid, text) to service_role;
