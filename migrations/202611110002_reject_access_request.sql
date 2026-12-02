-- PROPÓSITO: crea la función SQL que rechaza una solicitud en una sola
-- transacción. Actualiza el perfil y guarda el motivo, revisor y fecha.
-- SEGURIDAD: solo acepta un super_admin activo; FastAPI la llama con la clave
-- secreta de servidor (service_role), nunca desde el cliente de escritorio.
-- EJECUCIÓN: ejecutar después de 202611110001_approve_access_request.sql.
-- NOTA: la migración 005 reemplaza esta función para validar el permiso modular
-- "solicitudes"; la 006 la actualiza para respetar permisos individuales.
create or replace function public.reject_access_request(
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
  v_reviewer_status text;
  v_profile_status text;
begin
  if p_reason is null or length(btrim(p_reason)) < 3 or length(btrim(p_reason)) > 500 then
    raise exception using errcode = '22023', message = 'rejection reason must be 3 to 500 characters';
  end if;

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

  select p.status
    into v_profile_status
    from public.profiles p
   where p.id = v_user_id
   for update;

  if v_profile_status is distinct from 'pending_approval' then
    raise exception using errcode = 'P0001', message = 'profile is not pending';
  end if;

  update public.profiles
     set status = 'rejected'
   where id = v_user_id;

  update public.access_requests
     set status = 'rejected',
         reviewed_by = p_reviewer_id,
         reviewed_at = now(),
         rejection_reason = btrim(p_reason)
   where id = p_request_id;

  return jsonb_build_object(
    'request_id', p_request_id,
    'user_id', v_user_id,
    'status', 'rejected'
  );
end;
$$;

revoke all on function public.reject_access_request(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.reject_access_request(uuid, uuid, text) to service_role;
