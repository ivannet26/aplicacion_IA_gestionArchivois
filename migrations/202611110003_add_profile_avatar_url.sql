-- PROPÓSITO: agrega profiles.avatar_url para guardar la imagen del perfil.
-- ACEPTA: data URL (imágenes pequeñas), URL web o ruta futura de Supabase
-- Storage. Es nullable para que perfiles sin foto sigan usando iniciales.
-- EJECUCIÓN: aplicar una sola vez; no modifica ni elimina perfiles existentes.
alter table public.profiles
  add column if not exists avatar_url text;

comment on column public.profiles.avatar_url is
  'Optional profile image data URL, URL, or Supabase Storage object path.';
