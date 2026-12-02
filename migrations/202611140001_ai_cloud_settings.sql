-- PROPÓSITO: Arquitectura normalizada en 3 tablas para proveedores, modelos Cloud y configuración activa.
-- CREA: public.ai_providers, public.ai_models y public.ai_settings.
-- SEGURIDAD: RLS habilitado; acceso revocado a public/anon/authenticated y reservado exclusivamente a service_role (FastAPI).

create table if not exists public.ai_providers (
  provider_key text primary key check (provider_key in ('gemini', 'openai', 'anthropic')),
  display_name text not null,
  api_key_secret text,
  updated_by uuid references public.profiles(id) on delete set null,
  updated_at timestamptz not null default now()
);

create table if not exists public.ai_models (
  id text primary key,
  provider_key text not null references public.ai_providers(provider_key) on delete restrict,
  model_id text not null,
  display_name text not null,
  context_window_label text not null default '128K tokens · Multimodal',
  supports_vision boolean not null default true,
  enabled_for_users boolean not null default true,
  sort_order integer not null default 0,
  updated_at timestamptz not null default now(),
  unique (provider_key, model_id)
);

create index if not exists idx_ai_models_provider_sort
  on public.ai_models (provider_key, sort_order);

create table if not exists public.ai_settings (
  id smallint primary key default 1 check (id = 1),
  active_model_id text references public.ai_models(id) on delete set null,
  proxy_endpoint text not null default 'http://127.0.0.1:8000/ai',
  auto_fallback_to_local boolean not null default true,
  updated_by uuid references public.profiles(id) on delete set null,
  updated_at timestamptz not null default now()
);

alter table public.ai_providers enable row level security;
alter table public.ai_models enable row level security;
alter table public.ai_settings enable row level security;

revoke all on public.ai_providers, public.ai_models, public.ai_settings from public, anon, authenticated;
grant select, insert, update, delete on public.ai_providers, public.ai_models, public.ai_settings to service_role;

insert into public.ai_providers (provider_key, display_name) values
  ('gemini', 'Google Gemini'),
  ('openai', 'OpenAI'),
  ('anthropic', 'Anthropic Claude')
on conflict (provider_key) do nothing;

insert into public.ai_models (
  id,
  provider_key,
  model_id,
  display_name,
  context_window_label,
  supports_vision,
  enabled_for_users,
  sort_order
) values
  (
    'cloud-gemini-3-flash',
    'gemini',
    'gemini-3.0-flash',
    'Gemini 3.0 Flash',
    '1M tokens · Multimodal',
    true,
    true,
    0
  ),
  (
    'cloud-gemini-2.5-pro',
    'gemini',
    'gemini-2.5-pro',
    'Gemini 2.5 Pro',
    '1M tokens · Multimodal',
    true,
    true,
    1
  ),
  (
    'cloud-gpt-4o',
    'openai',
    'gpt-4o',
    'GPT-4o / Enterprise',
    '128K tokens · Multimodal',
    true,
    false,
    2
  )
on conflict (id) do nothing;

insert into public.ai_settings (
  id,
  active_model_id,
  proxy_endpoint,
  auto_fallback_to_local
) values (
  1,
  'cloud-gemini-3-flash',
  'http://127.0.0.1:8000/ai',
  true
)
on conflict (id) do nothing;
