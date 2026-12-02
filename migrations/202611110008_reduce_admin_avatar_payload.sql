-- PROPÓSITO: acelerar el listado administrativo con un índice parcial para
-- los perfiles visibles. Las fotos y logos se conservan y se siguen enviando.
-- SEGURIDAD/INTEGRIDAD: no elimina ni modifica perfiles, avatares ni permisos.
-- ORDEN: aplicar después de 007.

create index if not exists idx_profiles_admin_directory_recent
  on public.profiles (created_at desc)
  where status <> 'pending_approval';

-- Reafirma la consulta optimizada y garantiza que las fotos sigan visibles.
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

revoke all on function public.admin_list_users() from public, anon, authenticated;
grant execute on function public.admin_list_users() to service_role;

comment on function public.admin_list_users() is
  'Lista usuarios, correos, fotos y permisos efectivos para el panel administrativo.';
