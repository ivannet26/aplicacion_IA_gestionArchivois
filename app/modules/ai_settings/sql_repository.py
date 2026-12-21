"""Adaptador SQLAlchemy portable para configuración corporativa de IA Cloud."""

from __future__ import annotations

import copy
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.exceptions import AppError, ServiceUnavailableError
from app.core.logging import get_logger
from app.db.models import (
    AiModelRecord,
    AiProviderModel,
    AiSettingsModel,
    ProfileModel,
    ensure_utc,
    utc_now,
)
from app.db.seed import DEFAULT_AI_PROVIDERS
from app.db.sql_engine import get_session_factory, session_scope
from app.modules.ai_settings.repository import (
    _DEFAULT_MODELS,
    _DEFAULT_PROVIDERS,
    _DEFAULT_SETTINGS,
    _AiSettingsSupportMixin,
)

logger = get_logger("ai_settings.sql_repository")


def _resolve_valid_actor_id(session: Session, actor_id: str | None) -> str | None:
    if not actor_id or actor_id == "system":
        return None
    exists = session.scalar(select(ProfileModel.id).where(ProfileModel.id == actor_id))
    return str(exists) if exists is not None else None


class SqlAiSettingsRepository(_AiSettingsSupportMixin):
    """Implementación SQLAlchemy de ``AiSettingsRepositoryPort`` con transacciones ACID."""

    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        self._session_factory = session_factory

    def _scope(self):
        factory = self._session_factory or get_session_factory()
        return session_scope(session_factory=factory)

    @staticmethod
    def _provider_to_dict(row: AiProviderModel) -> dict[str, Any]:
        return {
            "provider_key": row.provider_key,
            "display_name": row.display_name,
            "api_key_secret": row.api_key_secret,
            "verification_status": row.verification_status,
            "last_verified_at": ensure_utc(row.last_verified_at),
        }

    @staticmethod
    def _model_to_dict(row: AiModelRecord) -> dict[str, Any]:
        return {
            "id": row.id,
            "provider_key": row.provider_key,
            "model_id": row.model_id,
            "display_name": row.display_name,
            "context_window_label": row.context_window_label,
            "supports_vision": bool(row.supports_vision),
            "enabled_for_users": bool(row.enabled_for_users),
            "capability": row.capability,
            "supports_tools": bool(row.supports_tools),
            "is_deprecated": bool(row.is_deprecated),
            "sort_order": int(row.sort_order),
        }

    @staticmethod
    def _settings_to_dict(row: AiSettingsModel) -> dict[str, Any]:
        return {
            "id": int(row.id),
            "active_model_id": row.active_model_id,
            "active_live_model_id": row.active_live_model_id,
            "active_stt_model_id": row.active_stt_model_id,
            "active_tts_model_id": row.active_tts_model_id,
            "proxy_endpoint": row.proxy_endpoint,
            "auto_fallback_to_local": bool(row.auto_fallback_to_local),
        }

    @staticmethod
    def _validate_active_capabilities(
        settings_row: dict[str, Any],
        model_rows: list[dict[str, Any]],
    ) -> None:
        by_id = {str(item["id"]): item for item in model_rows}
        checks = (
            ("active_model_id", "llm"),
            ("active_live_model_id", "live"),
            ("active_stt_model_id", "stt"),
            ("active_tts_model_id", "tts"),
        )
        for field_name, required_capability in checks:
            target_id = settings_row.get(field_name)
            if target_id is None:
                continue
            model = by_id.get(str(target_id))
            if model is None or model.get("capability") != required_capability:
                raise AppError(
                    f"El campo {field_name} debe apuntar a un modelo de capacidad '{required_capability}'.",
                    code="invalid_model_capability",
                    status_code=422,
                )

    def get_settings_data(self) -> dict[str, Any]:
        try:
            with self._scope() as session:
                provider_objs = session.scalars(select(AiProviderModel)).all()
                model_objs = session.scalars(
                    select(AiModelRecord).order_by(AiModelRecord.sort_order.asc())
                ).all()
                settings_obj = session.get(AiSettingsModel, 1)

                provider_rows = (
                    [self._provider_to_dict(row) for row in provider_objs]
                    if provider_objs
                    else copy.deepcopy(_DEFAULT_PROVIDERS)
                )
                model_rows = (
                    [self._model_to_dict(row) for row in model_objs]
                    if model_objs
                    else copy.deepcopy(_DEFAULT_MODELS)
                )
                settings_row = (
                    self._settings_to_dict(settings_obj)
                    if settings_obj is not None
                    else copy.deepcopy(_DEFAULT_SETTINGS)
                )
                return {
                    "providers": self._decrypt_provider_rows(provider_rows),
                    "models": model_rows,
                    "settings": settings_row,
                }
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error leyendo configuracion IA desde SQL: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo leer la configuración de IA desde SQL ({type(exc).__name__}).",
                code="ai_settings_unavailable",
            ) from exc

    def save_settings_data(
        self,
        payload: dict[str, Any],
        updated_by: str | None = None,
    ) -> dict[str, Any]:
        now_iso, actor_id, model_rows, settings_row, incoming_keys = self._prepare_save_artifacts(
            payload, updated_by
        )
        self._validate_active_capabilities(settings_row, model_rows)
        now = utc_now()

        try:
            with self._scope() as session:
                valid_actor_id = _resolve_valid_actor_id(session, actor_id)

                existing_providers = session.scalars(select(AiProviderModel)).all()
                by_key = {row.provider_key: row for row in existing_providers}
                for provider_key, display_name in DEFAULT_AI_PROVIDERS:
                    if provider_key not in by_key:
                        new_provider = AiProviderModel(
                            provider_key=provider_key,
                            display_name=display_name,
                            verification_status="unverified",
                            updated_at=now,
                        )
                        session.add(new_provider)
                        by_key[provider_key] = new_provider
                session.flush()

                base_rows = [
                    self._provider_to_dict(by_key[key])
                    for key in ("gemini", "openai", "anthropic")
                ]
                provider_updates = self._build_provider_updates(
                    base_rows,
                    incoming_keys,
                    updated_by=valid_actor_id or "system",
                    now_iso=now_iso,
                )
                for item in provider_updates:
                    provider_obj = by_key[item["provider_key"]]
                    provider_obj.display_name = item["display_name"]
                    provider_obj.api_key_secret = item["api_key_secret"]
                    provider_obj.verification_status = item["verification_status"]
                    raw_last = item["last_verified_at"]
                    if isinstance(raw_last, str):
                        provider_obj.last_verified_at = ensure_utc(datetime.fromisoformat(raw_last))
                    elif isinstance(raw_last, datetime):
                        provider_obj.last_verified_at = ensure_utc(raw_last)
                    else:
                        provider_obj.last_verified_at = None
                    provider_obj.updated_by = valid_actor_id
                    provider_obj.updated_at = now
                    item["updated_by"] = valid_actor_id

                existing_models = {
                    row.id: row for row in session.scalars(select(AiModelRecord)).all()
                }
                for row in model_rows:
                    model_obj = existing_models.get(row["id"])
                    if model_obj is None:
                        model_obj = AiModelRecord(id=row["id"])
                        session.add(model_obj)
                    model_obj.provider_key = row["provider_key"]
                    model_obj.model_id = row["model_id"]
                    model_obj.display_name = row["display_name"]
                    model_obj.context_window_label = row["context_window_label"]
                    model_obj.supports_vision = bool(row["supports_vision"])
                    model_obj.enabled_for_users = bool(row["enabled_for_users"])
                    model_obj.capability = row["capability"]
                    model_obj.supports_tools = bool(row["supports_tools"])
                    model_obj.is_deprecated = bool(row["is_deprecated"])
                    model_obj.sort_order = int(row["sort_order"])
                    model_obj.updated_at = now
                session.flush()

                # Actualizar primero ai_settings para liberar FKs hacia modelos obsoletos.
                settings_obj = session.get(AiSettingsModel, 1)
                if settings_obj is None:
                    settings_obj = AiSettingsModel(id=1)
                    session.add(settings_obj)
                settings_obj.active_model_id = settings_row["active_model_id"]
                settings_obj.active_live_model_id = settings_row["active_live_model_id"]
                settings_obj.active_stt_model_id = settings_row["active_stt_model_id"]
                settings_obj.active_tts_model_id = settings_row["active_tts_model_id"]
                settings_obj.proxy_endpoint = settings_row["proxy_endpoint"]
                settings_obj.auto_fallback_to_local = bool(settings_row["auto_fallback_to_local"])
                settings_obj.updated_by = valid_actor_id
                settings_obj.updated_at = now
                settings_row["updated_by"] = valid_actor_id
                session.flush()

                incoming_ids = {row["id"] for row in model_rows}
                stale_ids = [mid for mid in existing_models if mid not in incoming_ids]
                if stale_ids:
                    session.execute(
                        delete(AiModelRecord).where(AiModelRecord.id.in_(stale_ids))
                    )
                session.flush()

                return {
                    "providers": self._decrypt_provider_rows(provider_updates),
                    "models": model_rows,
                    "settings": settings_row,
                }
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error guardando configuracion IA en SQL: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo guardar la configuración de IA en SQL ({type(exc).__name__}).",
                code="ai_settings_save_failed",
            ) from exc

    def update_provider_verification(
        self,
        provider_key: str,
        status: str,
        *,
        updated_by: str | None = None,
    ) -> datetime:
        now = utc_now()
        try:
            with self._scope() as session:
                provider = session.get(AiProviderModel, provider_key)
                if provider is None:
                    display_name = dict(DEFAULT_AI_PROVIDERS).get(provider_key, provider_key)
                    provider = AiProviderModel(
                        provider_key=provider_key,
                        display_name=display_name,
                    )
                    session.add(provider)
                provider.verification_status = status
                provider.last_verified_at = now
                provider.updated_at = now
                provider.updated_by = _resolve_valid_actor_id(session, updated_by)
                session.flush()
                return now
        except AppError:
            raise
        except Exception as exc:
            logger.error(
                "Error actualizando verificación de proveedor %s en SQL: %s: %s",
                provider_key,
                type(exc).__name__,
                exc,
            )
            raise ServiceUnavailableError(
                f"No se pudo actualizar la verificación del proveedor en SQL ({type(exc).__name__}).",
                code="ai_provider_verification_update_failed",
            ) from exc
