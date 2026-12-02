-- PROPÓSITO: crea la función SQL que aprueba una solicitud de acceso en una
-- sola transacción. Activa el perfil, asigna el rol inicial viewer y registra
-- quién aprobó y cuándo.
-- SEGURIDAD: solo acepta un super_admin activo; FastAPI la llama con la clave
-- secreta de servidor (service_role), nunca desde el cliente de escritorio.
-- EJECUCIÓN: ejecutar una vez en Supabase SQL Editor, antes de la migración 002.
-- NOTA: la migración 005 reemplaza esta función para validar el permiso modular
-- "solicitudes" en lugar de exigir exclusivamente el rol super_admin.
create or replace function public.approve_access_request(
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
  select p.status
    into v_reviewer_status
    from public.profiles p
   where p.id = p_reviewer_id;

  if v_reviewer_status is distinct from 'active'
     or not exists (
       select 1
         from public.user_roles ur
         join public.roles r on r.id = ur.role_id
        where ur.user_id = p_reviewer_id
          and r.name = 'super_admin'
     ) then
    raise exception using errcode = '42501', message = 'active super_admin required';
  end if;

  select ar.user_id, ar.status
    into v_user_id, v_request_status
    from public.access_requests ar
   where ar.id = p_request_id
   for update;

  if not found then
    raise exception using errcode = 'P0002', message = 'access request not found';
  end if;

  if v_request_status <> 'pending' then
    raise exception using errcode = 'P0001', message = 'access request not pending';
  end if;

  select r.id
    into v_role_id
    from public.roles r
   where r.name = 'viewer';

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
     select 1 from public.user_roles ur
      where ur.user_id = v_user_id and ur.role_id = v_role_id
   );

  update public.access_requests
     set status = 'approved', reviewed_by = p_reviewer_id, reviewed_at = now(), rejection_reason = null
   where id = p_request_id;

  return jsonb_build_object(
    'request_id', p_request_id,
    'user_id', v_user_id,
    'status', 'approved',
    'role', 'viewer'
  );
end;
$$;

revoke all on function public.approve_access_request(uuid, uuid) from public, anon, authenticated;
grant execute on function public.approve_access_request(uuid, uuid) to service_role;
