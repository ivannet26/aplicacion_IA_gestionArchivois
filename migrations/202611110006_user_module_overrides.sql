-- PROPÓSITO: permite agregar o denegar módulos a una cuenta individual, sin
-- cambiar el rol ni afectar a otras personas con ese rol.
-- PRECEDENCIA: combina primero los permisos de sus roles y aplica después la
-- excepción individual; Inicio y Perfil personal siempre permanecen habilitados.
-- FUNCIONES: añade la validación común de permisos y actualiza aprobación/rechazo
-- para que también acepten permisos individuales de Solicitudes de acceso.
-- SEGURIDAD: solo un super_admin activo puede editar estas excepciones; no se
-- permiten overrides sobre una cuenta super_admin.
-- ORDEN: aplicar después de 005. Requiere module_permissions y role_module_permissions.
create table if not exists public.user_module_permissions (
  user_id uuid not null references public.profiles(id) on delete cascade,
  module_key text not null references public.module_permissions(module_key) on delete cascade,
  granted boolean not null,
  assigned_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  primary key (user_id, module_key)
);

alter table public.user_module_permissions enable row level security;
revoke all on public.user_module_permissions from public, anon, authenticated;
grant select, insert, update, delete on public.user_module_permissions to service_role;

create or replace function public.admin_set_user_modules(
  p_target_user_id uuid,
  p_reviewer_id uuid,
  p_module_keys text[]
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_reviewer_status text;
  v_target_exists boolean;
  v_is_super_admin boolean;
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

  select exists (select 1 from public.profiles p where p.id = p_target_user_id)
    into v_target_exists;
  if not v_target_exists then
    raise exception using errcode = 'P0002', message = 'target user not found';
  end if;

  select exists (
    select 1 from public.user_roles ur
    join public.roles r on r.id = ur.role_id
    where ur.user_id = p_target_user_id and r.name = 'super_admin'
  ) into v_is_super_admin;
  if v_is_super_admin then
    raise exception using errcode = '42501', message = 'cannot override super_admin';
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

  delete from public.user_module_permissions ump
   where ump.user_id = p_target_user_id;

  insert into public.user_module_permissions (user_id, module_key, granted, assigned_by)
  select p_target_user_id,
         mp.module_key,
         requested.module_key is not null,
         p_reviewer_id
    from public.module_permissions mp
    left join unnest(v_module_keys) requested(module_key)
      on requested.module_key = mp.module_key
   where (requested.module_key is not null) is distinct from (
     exists (
       select 1
         from public.user_roles ur
         join public.role_module_permissions rmp on rmp.role_id = ur.role_id
        where ur.user_id = p_target_user_id
          and rmp.module_key = mp.module_key
     )
   );
end;
$$;

create or replace function public.user_has_module_permission(
  p_user_id uuid,
  p_module_key text
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
     where p.id = p_user_id and p.status = 'active'
  )
  and (
    exists (
      select 1 from public.user_roles ur
      join public.roles r on r.id = ur.role_id
      where ur.user_id = p_user_id and r.name = 'super_admin'
    )
    or exists (
      select 1 from public.user_roles ur
      join public.role_module_permissions rmp on rmp.role_id = ur.role_id
      where ur.user_id = p_user_id and rmp.module_key = p_module_key
    )
    or exists (
      select 1 from public.user_module_permissions ump
      where ump.user_id = p_user_id
        and ump.module_key = p_module_key
        and ump.granted
    )
  )
  and not exists (
    select 1 from public.user_module_permissions ump
     where ump.user_id = p_user_id
       and ump.module_key = p_module_key
       and not ump.granted
  );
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
  v_role_id uuid;
begin
  if not public.user_has_module_permission(p_reviewer_id, 'solicitudes') then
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
begin
  if p_reason is null or length(btrim(p_reason)) < 3 or length(btrim(p_reason)) > 500 then
    raise exception using errcode = '22023', message = 'rejection reason must be 3 to 500 characters';
  end if;
  if not public.user_has_module_permission(p_reviewer_id, 'solicitudes') then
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

revoke all on function public.admin_set_user_modules(uuid, uuid, text[]) from public, anon, authenticated;
revoke all on function public.user_has_module_permission(uuid, text) from public, anon, authenticated;
revoke all on function public.admin_approve_access_request(uuid, uuid) from public, anon, authenticated;
revoke all on function public.admin_reject_access_request(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.admin_set_user_modules(uuid, uuid, text[]) to service_role;
grant execute on function public.user_has_module_permission(uuid, text) to service_role;
grant execute on function public.admin_approve_access_request(uuid, uuid) to service_role;
grant execute on function public.admin_reject_access_request(uuid, uuid, text) to service_role;
