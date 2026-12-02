-- PROPÓSITO: reducir el tiempo de carga de Historial y auditoría.
-- CAMBIO: concentra cada apartado en una consulta SQL; evita varias llamadas
-- HTTP a PostgREST y elimina el recorrido paginado de usuarios de Auth para
-- resolver correos individuales.
-- SEGURIDAD: funciones SECURITY DEFINER ejecutables solo desde el backend con
-- service_role; el cliente de escritorio no recibe acceso a auth.users.
-- ORDEN: aplicar después de las migraciones 005 y 006.

create index if not exists idx_profiles_created_at_desc
  on public.profiles (created_at desc);

create index if not exists idx_access_requests_reviewed_at_desc
  on public.access_requests (reviewed_at desc)
  where status in ('approved', 'rejected');

-- Entrega usuarios, correo, roles y permisos efectivos de forma conjunta.
create or replace function public.admin_list_users()
returns table (
  id uuid,
  full_name text,
  email text,
  avatar_url text,
  status text,
  roles text[],
  module_keys text[],
  created_at timestamptz
)
language sql
stable
security definer
set search_path = ''
as $$
  with selected_profiles as (
    select p.id, p.full_name, p.avatar_url, p.status, p.created_at
      from public.profiles p
     where p.status <> 'pending_approval'
     order by p.created_at desc
     limit 500
  ), role_summary as (
    select ur.user_id,
           array_agg(distinct r.name order by r.name) as roles,
           bool_or(r.name = 'super_admin') as is_super_admin
      from public.user_roles ur
      join public.roles r on r.id = ur.role_id
      join selected_profiles p on p.id = ur.user_id
     group by ur.user_id
  )
  select p.id,
         coalesce(p.full_name, 'Usuario')::text,
         au.email::text,
         p.avatar_url,
         p.status::text,
         coalesce(rs.roles, array[]::text[]),
         array(
           select mp.module_key
             from public.module_permissions mp
             left join public.user_module_permissions ump
               on ump.user_id = p.id and ump.module_key = mp.module_key
            where coalesce(rs.is_super_admin, false)
               or mp.module_key in ('inicio', 'perfil')
               or case
                    when ump.user_id is not null then ump.granted
                    else exists (
                      select 1
                        from public.user_roles ur
                        join public.role_module_permissions rmp on rmp.role_id = ur.role_id
                       where ur.user_id = p.id
                         and rmp.module_key = mp.module_key
                    )
                  end
            order by mp.module_key
         ),
         p.created_at
    from selected_profiles p
    left join role_summary rs on rs.user_id = p.id
    left join auth.users au on au.id = p.id
   order by p.created_at desc;
$$;

-- Entrega el historial reciente con nombres y correos mediante joins directos.
create or replace function public.admin_list_access_decisions()
returns table (
  id_request uuid,
  user_id uuid,
  full_name text,
  email text,
  message text,
  status text,
  created_at timestamptz,
  reviewed_by uuid,
  reviewer_name text,
  reviewed_at timestamptz,
  rejection_reason text
)
language sql
stable
security definer
set search_path = ''
as $$
  select ar.id,
         ar.user_id,
         coalesce(requester.full_name, 'Usuario')::text,
         requester_auth.email::text,
         coalesce(ar.message, '')::text,
         ar.status::text,
         ar.created_at,
         ar.reviewed_by,
         reviewer.full_name::text,
         ar.reviewed_at,
         ar.rejection_reason::text
    from public.access_requests ar
    left join public.profiles requester on requester.id = ar.user_id
    left join auth.users requester_auth on requester_auth.id = ar.user_id
    left join public.profiles reviewer on reviewer.id = ar.reviewed_by
   where ar.status in ('approved', 'rejected')
   order by ar.reviewed_at desc
   limit 500;
$$;

revoke all on function public.admin_list_users() from public, anon, authenticated;
revoke all on function public.admin_list_access_decisions() from public, anon, authenticated;
grant execute on function public.admin_list_users() to service_role;
grant execute on function public.admin_list_access_decisions() to service_role;

comment on function public.admin_list_users() is
  'Lista hasta 500 usuarios con correos, roles y permisos efectivos para el panel administrativo.';
comment on function public.admin_list_access_decisions() is
  'Lista hasta 500 decisiones recientes de acceso con nombres y correo del solicitante.';
