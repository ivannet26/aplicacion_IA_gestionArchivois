-- PURPOSE: Evolve the AI schema to support the provider -> API key -> model discovery flow.
-- ADDS:
--   1. ai_providers: API key verification status and last verification timestamp.
--   2. ai_models: capability category (llm, live, stt, tts), tool support and deprecation flag.
--   3. ai_settings: one active model per capability, with indexed foreign keys.
--   4. Trigger that guarantees each active_* column points to a model of the matching capability.
--   5. Singleton row (id = 1) initialization.
-- SECURITY: Tables keep RLS enabled and remain accessible only to service_role (FastAPI).
-- ORDER: Apply after 202611140001_ai_cloud_settings.sql. Idempotent.

-- 1. API key verification status per provider
alter table public.ai_providers
  add column if not exists verification_status text not null default 'unverified',
  add column if not exists last_verified_at timestamptz;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'ai_providers_verification_status_check'
      and conrelid = 'public.ai_providers'::regclass
  ) then
    alter table public.ai_providers
      add constraint ai_providers_verification_status_check
      check (verification_status in ('unverified', 'valid', 'invalid', 'quota_exceeded'));
  end if;
end $$;

update public.ai_providers
   set display_name = 'Anthropic Claude',
       updated_at = now()
 where provider_key = 'anthropic'
   and display_name <> 'Anthropic Claude';

-- 2. Capability classification for the model catalog
alter table public.ai_models
  add column if not exists capability text not null default 'llm',
  add column if not exists supports_tools boolean not null default true,
  add column if not exists is_deprecated boolean not null default false;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'ai_models_capability_check'
      and conrelid = 'public.ai_models'::regclass
  ) then
    alter table public.ai_models
      add constraint ai_models_capability_check
      check (capability in ('llm', 'live', 'stt', 'tts'));
  end if;
end $$;

create index if not exists idx_ai_models_capability_enabled
  on public.ai_models (capability, enabled_for_users, sort_order);

-- 3. One active model per capability (active_model_id remains the main LLM)
alter table public.ai_settings
  add column if not exists active_live_model_id text,
  add column if not exists active_stt_model_id text,
  add column if not exists active_tts_model_id text;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'ai_settings_active_live_model_id_fkey'
      and conrelid = 'public.ai_settings'::regclass
  ) then
    alter table public.ai_settings
      add constraint ai_settings_active_live_model_id_fkey
      foreign key (active_live_model_id) references public.ai_models(id) on delete set null;
  end if;

  if not exists (
    select 1 from pg_constraint
    where conname = 'ai_settings_active_stt_model_id_fkey'
      and conrelid = 'public.ai_settings'::regclass
  ) then
    alter table public.ai_settings
      add constraint ai_settings_active_stt_model_id_fkey
      foreign key (active_stt_model_id) references public.ai_models(id) on delete set null;
  end if;

  if not exists (
    select 1 from pg_constraint
    where conname = 'ai_settings_active_tts_model_id_fkey'
      and conrelid = 'public.ai_settings'::regclass
  ) then
    alter table public.ai_settings
      add constraint ai_settings_active_tts_model_id_fkey
      foreign key (active_tts_model_id) references public.ai_models(id) on delete set null;
  end if;
end $$;

create index if not exists idx_ai_settings_active_model_id on public.ai_settings (active_model_id);
create index if not exists idx_ai_settings_active_live_model_id on public.ai_settings (active_live_model_id);
create index if not exists idx_ai_settings_active_stt_model_id on public.ai_settings (active_stt_model_id);
create index if not exists idx_ai_settings_active_tts_model_id on public.ai_settings (active_tts_model_id);
create index if not exists idx_ai_settings_updated_by on public.ai_settings (updated_by);
create index if not exists idx_ai_providers_updated_by on public.ai_providers (updated_by);

-- 4. Guarantee that each active_* column references a model of the matching capability
create or replace function public.ai_settings_validate_capabilities()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_capability text;
begin
  if new.active_model_id is not null then
    select m.capability into v_capability from public.ai_models m where m.id = new.active_model_id;
    if v_capability is distinct from 'llm' then
      raise exception using errcode = '23514', message = 'active_model_id must reference an llm model';
    end if;
  end if;

  if new.active_live_model_id is not null then
    select m.capability into v_capability from public.ai_models m where m.id = new.active_live_model_id;
    if v_capability is distinct from 'live' then
      raise exception using errcode = '23514', message = 'active_live_model_id must reference a live model';
    end if;
  end if;

  if new.active_stt_model_id is not null then
    select m.capability into v_capability from public.ai_models m where m.id = new.active_stt_model_id;
    if v_capability is distinct from 'stt' then
      raise exception using errcode = '23514', message = 'active_stt_model_id must reference an stt model';
    end if;
  end if;

  if new.active_tts_model_id is not null then
    select m.capability into v_capability from public.ai_models m where m.id = new.active_tts_model_id;
    if v_capability is distinct from 'tts' then
      raise exception using errcode = '23514', message = 'active_tts_model_id must reference a tts model';
    end if;
  end if;

  return new;
end;
$$;

revoke all on function public.ai_settings_validate_capabilities() from public, anon, authenticated;

drop trigger if exists trg_ai_settings_validate_capabilities on public.ai_settings;
create trigger trg_ai_settings_validate_capabilities
  before insert or update on public.ai_settings
  for each row execute function public.ai_settings_validate_capabilities();

-- 5. Singleton configuration row linked to the current model, if it exists
insert into public.ai_settings (id, active_model_id, proxy_endpoint, auto_fallback_to_local)
select 1, m.id, 'http://127.0.0.1:8000/ai', true
  from public.ai_models m
 where m.id = 'cloud-gemini-3.8-flash'
   and m.capability = 'llm'
on conflict (id) do nothing;

insert into public.ai_settings (id, active_model_id, proxy_endpoint, auto_fallback_to_local)
values (1, null, 'http://127.0.0.1:8000/ai', true)
on conflict (id) do nothing;
