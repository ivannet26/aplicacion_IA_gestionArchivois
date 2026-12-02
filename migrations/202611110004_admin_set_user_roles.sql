-- PROPÓSITO: crea la función SQL para agregar o quitar roles existentes de una
-- cuenta desde el panel de administración.
-- SEGURIDAD: requiere un super_admin activo; no permite agregar ni quitar el
-- rol super_admin. La operación es atómica y registra assigned_by.
-- EJECUCIÓN: aplicar antes de usar el lápiz de edición de roles por usuario.
create or replace function public.admin_set_user_roles(
  p_target_user_id uuid,
  p_reviewer_id uuid,
  p_role_names text[]
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_reviewer_status text;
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

  if not exists (select 1 from public.profiles p where p.id = p_target_user_id) then
    raise exception using errcode = 'P0002', message = 'target user not found';
  end if;

  if coalesce(array_length(p_role_names, 1), 0) > 50
     or 'super_admin' = any(coalesce(p_role_names, array[]::text[])) then
    raise exception using errcode = '22023', message = 'invalid role assignment';
  end if;

  if exists (
    select 1
      from unnest(coalesce(p_role_names, array[]::text[])) requested(name)
      left join public.roles r on r.name = requested.name
     where r.id is null
  ) then
    raise exception using errcode = 'P0001', message = 'unknown role';
  end if;

  delete from public.user_roles ur
   using public.roles r
   where ur.role_id = r.id
     and ur.user_id = p_target_user_id
     and r.name <> 'super_admin'
     and not (r.name = any(coalesce(p_role_names, array[]::text[])));

  insert into public.user_roles (user_id, role_id, assigned_by)
  select p_target_user_id, r.id, p_reviewer_id
    from public.roles r
   where r.name = any(coalesce(p_role_names, array[]::text[]))
  on conflict do nothing;
end;
$$;

revoke all on function public.admin_set_user_roles(uuid, uuid, text[]) from public, anon, authenticated;
grant execute on function public.admin_set_user_roles(uuid, uuid, text[]) to service_role;
