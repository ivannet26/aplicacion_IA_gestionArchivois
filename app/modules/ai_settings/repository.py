"""Adaptadores de persistencia para configuración corporativa de IA Cloud.

Separa explícitamente:
- ``SupabaseAiSettingsRepository``: adaptador de producción respaldado por Supabase (3 tablas).
- ``InMemoryAiSettingsRepository``: adaptador en memoria para pruebas y ejecución aislada.
- ``AiSettingsRepository``: fachada retrocompatible que soporta ``use_memory_fallback``.
"""

from __future__ import annotations

import copy
import threading
from datetime import datetime, timezone
from typing import Any

from supabase import Client

from app.core.config import get_settings
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.exceptions import AppError, ServiceUnavailableError
from app.core.logging import get_logger
from app.db.conexion import get_supabase_admin

logger = get_logger("ai_settings.repository")

_DEFAULT_PROVIDERS: list[dict[str, Any]] = [
    {
        "provider_key": "gemini",
        "display_name": "Google Gemini",
        "api_key_secret": None,
        "verification_status": "unverified",
        "last_verified_at": None,
    },
    {
        "provider_key": "openai",
        "display_name": "OpenAI",
        "api_key_secret": None,
        "verification_status": "unverified",
        "last_verified_at": None,
    },
    {
        "provider_key": "anthropic",
        "display_name": "Anthropic Claude",
        "api_key_secret": None,
        "verification_status": "unverified",
        "last_verified_at": None,
    },
]

_DEFAULT_MODELS: list[dict[str, Any]] = [
    {
        "id": "cloud-gemini-3.8-flash",
        "provider_key": "gemini",
        "model_id": "gemini-3.8-flash",
        "display_name": "Gemini 3.8 Flash",
        "context_window_label": "1M tokens · Multimodal",
        "supports_vision": True,
        "enabled_for_users": True,
        "sort_order": 0,
        "capability": "llm",
        "supports_tools": True,
        "is_deprecated": False,
    }
]

_DEFAULT_SETTINGS: dict[str, Any] = {
    "id": 1,
    "active_model_id": "cloud-gemini-3.8-flash",
    "proxy_endpoint": "http://127.0.0.1:8000/ai",
    "auto_fallback_to_local": True,
    "active_live_model_id": None,
    "active_stt_model_id": None,
    "active_tts_model_id": None,
}

_fallback_lock = threading.Lock()
_fallback_state: dict[str, Any] = {
    "providers": copy.deepcopy(_DEFAULT_PROVIDERS),
    "models": copy.deepcopy(_DEFAULT_MODELS),
    "settings": copy.deepcopy(_DEFAULT_SETTINGS),
}


def reset_fallback_state() -> None:
    """Restaura el estado de respaldo en memoria (útil en pruebas unitarias)."""
    with _fallback_lock:
        _fallback_state["providers"] = copy.deepcopy(_DEFAULT_PROVIDERS)
        _fallback_state["models"] = copy.deepcopy(_DEFAULT_MODELS)
        _fallback_state["settings"] = copy.deepcopy(_DEFAULT_SETTINGS)


class _AiSettingsSupportMixin:
    """Utilidades compartidas de cifrado Fernet y normalización de filas."""

    @staticmethod
    def _require_encryption_key() -> str:
        """Obtiene la clave Fernet del entorno o falla si no está configurada."""
        key = get_settings().ai_secrets_encryption_key
        if key is None:
            raise ServiceUnavailableError(
                "Falta AI_SECRETS_ENCRYPTION_KEY en la configuracion del servidor.",
                code="encryption_key_missing",
            )
        return key.get_secret_value()

    @classmethod
    def _encrypt_for_storage(cls, plaintext: str | None) -> str | None:
        """Cifra una API Key nueva antes de persistirla."""
        if plaintext is None:
            return None
        cleaned = plaintext.strip()
        if not cleaned:
            return None
        return encrypt_secret(cleaned, cls._require_encryption_key())

    @classmethod
    def _decrypt_from_storage(cls, stored: Any) -> str | None:
        """Descifra un token Fernet almacenado."""
        if not stored:
            return None
        text = str(stored).strip()
        if not text:
            return None
        if not text.startswith("gAAAA"):
            return text
        try:
            return decrypt_secret(text, cls._require_encryption_key())
        except ValueError as exc:
            raise ServiceUnavailableError(
                "No se pudo descifrar una API Key almacenada.",
                code="secret_decryption_failed",
            ) from exc

    @classmethod
    def _decrypt_provider_rows(cls, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Devuelve copias de las filas de proveedores con las llaves descifradas."""
        return [
            {
                **row,
                "api_key_secret": cls._decrypt_from_storage(row.get("api_key_secret")),
            }
            for row in rows
        ]

    @classmethod
    def _resolve_next_api_key(
        cls,
        incoming_key: str | None,
        existing_secret: str | None,
    ) -> tuple[str | None, bool]:
        if incoming_key is None:
            return existing_secret, False
        cleaned = incoming_key.strip()
        if not cleaned or "•" in cleaned:
            return existing_secret, False
        return cls._encrypt_for_storage(cleaned), True

    @staticmethod
    def _resolve_active_model_id(
        payload: dict[str, Any],
        model_rows: list[dict[str, Any]],
    ) -> str | None:
        llm_rows = [row for row in model_rows if row.get("capability", "llm") == "llm"]
        if not llm_rows:
            return None
        target_provider = payload["api_provider"]
        target_model_id = payload["api_model"]

        for row in llm_rows:
            if row["provider_key"] == target_provider and row["model_id"] == target_model_id:
                return str(row["id"])
        for row in llm_rows:
            if row["model_id"] == target_model_id:
                return str(row["id"])
        return str(llm_rows[0]["id"])

    @staticmethod
    def _resolve_capability_model_id(
        target: str | None,
        capability: str,
        model_rows: list[dict[str, Any]],
    ) -> str | None:
        if not target:
            return None
        cleaned = target.strip()
        if not cleaned:
            return None
        for row in model_rows:
            if row.get("capability") != capability:
                continue
            if str(row["id"]) == cleaned or str(row["model_id"]) == cleaned:
                return str(row["id"])
        return None

    @staticmethod
    def _collect_incoming_keys(payload: dict[str, Any]) -> dict[str, str]:
        incoming: dict[str, str] = {}
        raw_map = payload.get("provider_api_keys") or {}
        for provider_key, value in raw_map.items():
            if isinstance(value, str):
                incoming[str(provider_key)] = value
        active_key = payload.get("api_key")
        if isinstance(active_key, str):
            incoming[str(payload["api_provider"])] = active_key
        return incoming

    @classmethod
    def _build_provider_updates(
        cls,
        base_rows: list[dict[str, Any]],
        incoming_keys: dict[str, str],
        *,
        updated_by: str,
        now_iso: str,
    ) -> list[dict[str, Any]]:
        updates: list[dict[str, Any]] = []
        for current in base_rows:
            pkey = str(current["provider_key"])
            next_secret, key_changed = cls._resolve_next_api_key(
                incoming_keys.get(pkey),
                current.get("api_key_secret"),
            )
            updates.append(
                {
                    "provider_key": pkey,
                    "display_name": str(current["display_name"]),
                    "api_key_secret": next_secret,
                    "verification_status": (
                        "unverified" if key_changed else str(current.get("verification_status") or "unverified")
                    ),
                    "last_verified_at": None if key_changed else current.get("last_verified_at"),
                    "updated_by": updated_by,
                    "updated_at": now_iso,
                }
            )
        return updates

    @classmethod
    def _prepare_save_artifacts(
        cls,
        payload: dict[str, Any],
        updated_by: str | None,
    ) -> tuple[str, str, list[dict[str, Any]], dict[str, Any], dict[str, str]]:
        now_iso = datetime.now(timezone.utc).isoformat()
        actor_id = updated_by or "system"
        model_rows = [
            {
                "id": item["id"],
                "provider_key": item["provider"],
                "model_id": item["model_id"],
                "display_name": item["display_name"],
                "context_window_label": item["context_window_label"],
                "supports_vision": item["supports_vision"],
                "enabled_for_users": item["enabled_for_users"],
                "capability": item.get("capability", "llm"),
                "supports_tools": item.get("supports_tools", True),
                "is_deprecated": item.get("is_deprecated", False),
                "sort_order": index,
                "updated_at": now_iso,
            }
            for index, item in enumerate(payload["cloud_catalog"])
        ]
        settings_row = {
            "id": 1,
            "active_model_id": cls._resolve_active_model_id(payload, model_rows),
            "active_live_model_id": cls._resolve_capability_model_id(
                payload.get("active_live_model_id"), "live", model_rows
            ),
            "active_stt_model_id": cls._resolve_capability_model_id(
                payload.get("active_stt_model_id"), "stt", model_rows
            ),
            "active_tts_model_id": cls._resolve_capability_model_id(
                payload.get("active_tts_model_id"), "tts", model_rows
            ),
            "proxy_endpoint": payload["api_endpoint"],
            "auto_fallback_to_local": payload["auto_fallback_to_local_on_quota"],
            "updated_by": actor_id,
            "updated_at": now_iso,
        }
        incoming_keys = cls._collect_incoming_keys(payload)
        return now_iso, actor_id, model_rows, settings_row, incoming_keys

    @staticmethod
    def _build_verification_patch(
        status: str,
        *,
        updated_by: str | None = None,
    ) -> tuple[datetime, dict[str, Any]]:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        patch: dict[str, Any] = {
            "verification_status": status,
            "last_verified_at": now_iso,
            "updated_at": now_iso,
        }
        if updated_by is not None:
            patch["updated_by"] = updated_by
        return now, patch


class InMemoryAiSettingsRepository(_AiSettingsSupportMixin):
    """Adaptador en memoria puro para configuración IA Cloud (tests y modo aislado)."""

    def __init__(
        self,
        *,
        state: dict[str, Any] | None = None,
        lock: threading.Lock | None = None,
    ) -> None:
        self._state = state if state is not None else _fallback_state
        self._lock = lock if lock is not None else _fallback_lock

    def get_settings_data(self) -> dict[str, Any]:
        with self._lock:
            snapshot = copy.deepcopy(self._state)
        snapshot["providers"] = self._decrypt_provider_rows(snapshot["providers"])
        return snapshot

    def save_settings_data(
        self,
        payload: dict[str, Any],
        updated_by: str | None = None,
    ) -> dict[str, Any]:
        now_iso, actor_id, model_rows, settings_row, incoming_keys = self._prepare_save_artifacts(
            payload, updated_by
        )
        with self._lock:
            next_providers = self._build_provider_updates(
                self._state["providers"],
                incoming_keys,
                updated_by=actor_id,
                now_iso=now_iso,
            )
            self._state["providers"] = next_providers
            self._state["models"] = model_rows
            self._state["settings"] = settings_row
            snapshot = copy.deepcopy(self._state)
        snapshot["providers"] = self._decrypt_provider_rows(snapshot["providers"])
        return snapshot

    def update_provider_verification(
        self,
        provider_key: str,
        status: str,
        *,
        updated_by: str | None = None,
    ) -> datetime:
        now, patch = self._build_verification_patch(status, updated_by=updated_by)
        with self._lock:
            for row in self._state["providers"]:
                if str(row["provider_key"]) == provider_key:
                    row.update(patch)
                    break
        return now


class SupabaseAiSettingsRepository(_AiSettingsSupportMixin):
    """Adaptador Supabase puro para configuración IA Cloud (falla rápido ante error)."""

    def __init__(self, client: Client | None = None) -> None:
        self._client = client

    def _get_client(self) -> Client:
        if self._client is None:
            self._client = get_supabase_admin()
        return self._client

    def get_settings_data(self) -> dict[str, Any]:
        try:
            client = self._get_client()
            provider_rows = (
                client.table("ai_providers")
                .select("provider_key,display_name,api_key_secret,verification_status,last_verified_at")
                .execute()
                .data
                or []
            )
            model_rows = (
                client.table("ai_models")
                .select("*")
                .order("sort_order")
                .execute()
                .data
                or []
            )
            settings_rows = (
                client.table("ai_settings")
                .select("*")
                .eq("id", 1)
                .limit(1)
                .execute()
                .data
                or []
            )
            return {
                "providers": self._decrypt_provider_rows(provider_rows),
                "models": model_rows,
                "settings": settings_rows[0] if settings_rows else copy.deepcopy(_DEFAULT_SETTINGS),
            }
        except AppError:
            raise
        except Exception as exc:
            logger.error(
                "Error leyendo configuracion IA desde Supabase (%s).",
                type(exc).__name__,
            )
            raise ServiceUnavailableError(
                "No se pudo leer la configuracion de IA desde la base de datos.",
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
        try:
            client = self._get_client()
            existing_provider_rows = (
                client.table("ai_providers")
                .select("provider_key,display_name,api_key_secret,verification_status,last_verified_at")
                .execute()
                .data
                or copy.deepcopy(_DEFAULT_PROVIDERS)
            )
            provider_updates = self._build_provider_updates(
                existing_provider_rows,
                incoming_keys,
                updated_by=actor_id,
                now_iso=now_iso,
            )

            client.table("ai_providers").upsert(provider_updates, on_conflict="provider_key").execute()
            if model_rows:
                client.table("ai_models").upsert(model_rows, on_conflict="id").execute()
            client.table("ai_settings").upsert(settings_row, on_conflict="id").execute()

            current_model_rows = client.table("ai_models").select("id").execute().data or []
            incoming_ids = {row["id"] for row in model_rows}
            stale_ids = [
                str(row["id"]) for row in current_model_rows if str(row["id"]) not in incoming_ids
            ]
            if stale_ids:
                client.table("ai_models").delete().in_("id", stale_ids).execute()

            return {
                "providers": self._decrypt_provider_rows(provider_updates),
                "models": model_rows,
                "settings": settings_row,
            }
        except AppError:
            raise
        except Exception as exc:
            logger.error(
                "Error guardando configuracion IA en Supabase (%s).",
                type(exc).__name__,
            )
            raise ServiceUnavailableError(
                "No se pudo guardar la configuracion de IA en la base de datos.",
                code="ai_settings_save_failed",
            ) from exc

    def update_provider_verification(
        self,
        provider_key: str,
        status: str,
        *,
        updated_by: str | None = None,
    ) -> datetime:
        now, patch = self._build_verification_patch(status, updated_by=updated_by)
        try:
            client = self._get_client()
            client.table("ai_providers").update(patch).eq("provider_key", provider_key).execute()
            return now
        except AppError:
            raise
        except Exception as exc:
            logger.error(
                "Error actualizando verification de proveedor %s en Supabase (%s)",
                provider_key,
                type(exc).__name__,
            )
            raise ServiceUnavailableError(
                "No se pudo actualizar el estado de verificacion del proveedor.",
                code="ai_provider_verification_update_failed",
            ) from exc


class AiSettingsRepository(_AiSettingsSupportMixin):
    """Fachada retrocompatible sobre ``SupabaseAiSettingsRepository`` y respaldo en memoria."""

    def __init__(self, client: Client | None = None, *, use_memory_fallback: bool = False) -> None:
        self._primary = SupabaseAiSettingsRepository(client=client)
        self._memory = InMemoryAiSettingsRepository()
        self._use_memory_fallback = use_memory_fallback

    def get_settings_data(self) -> dict[str, Any]:
        try:
            return self._primary.get_settings_data()
        except ServiceUnavailableError as exc:
            if not self._use_memory_fallback:
                raise
            logger.warning(
                "No se pudo leer Supabase (%s); usando respaldo en memoria para pruebas.",
                exc.code,
            )
            return self._memory.get_settings_data()

    def save_settings_data(
        self,
        payload: dict[str, Any],
        updated_by: str | None = None,
    ) -> dict[str, Any]:
        try:
            return self._primary.save_settings_data(payload, updated_by=updated_by)
        except ServiceUnavailableError as exc:
            if not self._use_memory_fallback:
                raise
            logger.warning(
                "No se pudo guardar en Supabase (%s); guardando respaldo en memoria para pruebas.",
                exc.code,
            )
            return self._memory.save_settings_data(payload, updated_by=updated_by)

    def update_provider_verification(
        self,
        provider_key: str,
        status: str,
        *,
        updated_by: str | None = None,
    ) -> datetime:
        try:
            return self._primary.update_provider_verification(
                provider_key, status, updated_by=updated_by
            )
        except ServiceUnavailableError:
            if not self._use_memory_fallback:
                raise
            return self._memory.update_provider_verification(
                provider_key, status, updated_by=updated_by
            )
