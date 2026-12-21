"""Reglas de negocio y autorización para la configuración IA Cloud (3 tablas)."""

from __future__ import annotations

from collections.abc import AsyncIterator
import time
from typing import Any

from app.core.exceptions import AppError, ForbiddenError, NotFoundError, ServiceUnavailableError
from app.modules.ai_settings.ports import (
    AiProvidersClientPort,
    AiSettingsRepositoryPort,
)
from app.modules.ai_settings.schemas import (
    AiChatRequest,
    AiChatResponse,
    AiCloudSettingsResponse,
    AiProviderStatusSchema,
    AiSttRequest,
    AiSttResponse,
    AiTtsRequest,
    AiTtsResponse,
    CloudModelCatalogItemSchema,
    CloudProvider,
    DiscoverModelsRequest,
    DiscoverModelsResponse,
    ModelCapability,
    TestProxyResponse,
    UpdateAiCloudSettingsRequest,
)
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse


class AiSettingsService:
    # Inyectamos puertos Protocol para desacoplar lógica de negocio de Supabase/HTTP concretos
    def __init__(
        self,
        repository: AiSettingsRepositoryPort | None = None,
        providers_client: AiProvidersClientPort | None = None,
    ) -> None:
        if repository is None or providers_client is None:
            from app.core.container import (
                get_ai_providers_client,
                get_ai_settings_repository,
            )

            if repository is None:
                repository = get_ai_settings_repository()
            if providers_client is None:
                providers_client = get_ai_providers_client()
        self._repository: AiSettingsRepositoryPort = repository
        self._providers_client: AiProvidersClientPort = providers_client

    # Candado basico: si no eres super_admin, no tocas la config Cloud
    @staticmethod
    def _ensure_super_admin(user: CurrentUserResponse) -> None:
        if "super_admin" not in user.roles:
            raise ForbiddenError(
                "Solo un superadministrador puede modificar la configuración Cloud.",
                code="admin_required",
            )

    # Convierte "AIzaSy123456xyz" en "AIza••••••••xyz" para que nunca viaje la llave completa al front
    @staticmethod
    def _mask_key(secret: str | None) -> str | None:
        if not secret:
            return None
        cleaned = secret.strip()
        if not cleaned:
            return None
        if len(cleaned) >= 8:
            return f"{cleaned[:4]}••••••••{cleaned[-3:]}"
        return "••••••••"

    # Busca cual es el modelo LLM principal activo mirando la FK de ai_settings contra ai_models
    @staticmethod
    def _resolve_active_model(
        settings_row: dict[str, Any],
        model_rows: list[dict[str, Any]],
    ) -> tuple[CloudProvider, str]:
        active_id = settings_row.get("active_model_id")
        if active_id:
            for row in model_rows:
                if str(row["id"]) == str(active_id):
                    return row["provider_key"], str(row["model_id"])
        # Si no habia activo guardado, agarra el primer LLM del catalogo
        for row in model_rows:
            if row.get("capability", "llm") == "llm":
                return row["provider_key"], str(row["model_id"])
        if model_rows:
            return model_rows[0]["provider_key"], str(model_rows[0]["model_id"])
        return "gemini", "gemini-3.8-flash"

    # Traduce el id interno de Postgres ("cloud-gemini-live-...") al modelId que usa React ("gemini-live-...")
    @staticmethod
    def _resolve_capability_model(
        fk_id: Any,
        model_rows: list[dict[str, Any]],
    ) -> str | None:
        if not fk_id:
            return None
        target = str(fk_id)
        for row in model_rows:
            if str(row["id"]) == target:
                return str(row["model_id"])
        return None

    # Frena antes de tocar Postgres si intentan poner un modelo TTS en el slot de Voz Live, etc.
    @staticmethod
    def _validate_capability_assignment(
        target: str | None,
        capability: ModelCapability,
        catalog: list[CloudModelCatalogItemSchema],
    ) -> None:
        if not target or not target.strip():
            return
        cleaned = target.strip()
        for item in catalog:
            if item.id == cleaned or item.model_id == cleaned:
                if item.capability != capability:
                    raise AppError(
                        f"El modelo '{cleaned}' no pertenece a la categoría '{capability}'.",
                        code="invalid_capability_model",
                        status_code=400,
                    )
                return
        raise AppError(
            f"El modelo '{cleaned}' no existe en el catálogo para '{capability}'.",
            code="capability_model_not_found",
            status_code=400,
        )

    # Saca la API key descifrada de un proveedor puntual desde la lista que trajo el repo
    @staticmethod
    def _find_provider_secret(
        provider_rows: list[dict[str, Any]],
        provider: CloudProvider,
    ) -> str | None:
        for row in provider_rows:
            if str(row.get("provider_key")) == provider:
                raw = row.get("api_key_secret")
                cleaned = str(raw).strip() if raw else ""
                return cleaned or None
        return None

    # Arma la respuesta final del GET/PUT. Si include_hidden=False (usuario normal), oculta mascaras y modelos privados
    @classmethod
    def _build_response(
        cls,
        data: dict[str, Any],
        *,
        include_hidden: bool,
    ) -> AiCloudSettingsResponse:
        settings_row = data["settings"]
        provider_rows = data["providers"]
        model_rows = data["models"]

        active_provider, active_model = cls._resolve_active_model(settings_row, model_rows)

        provider_statuses: list[AiProviderStatusSchema] = []
        secrets_by_provider: dict[str, str | None] = {}
        for row in provider_rows:
            pkey = str(row["provider_key"])
            raw_secret = row.get("api_key_secret")
            secret_str = str(raw_secret).strip() if raw_secret else None
            secrets_by_provider[pkey] = secret_str or None
            masked = cls._mask_key(secret_str) if include_hidden else None
            provider_statuses.append(
                AiProviderStatusSchema(
                    provider_key=row["provider_key"],
                    display_name=str(row["display_name"]),
                    has_api_key=bool(secret_str),
                    api_key_masked=masked,
                    verification_status=row.get("verification_status") or "unverified",
                    last_verified_at=row.get("last_verified_at"),
                )
            )

        catalog = [
            CloudModelCatalogItemSchema(
                id=str(row["id"]),
                provider=row["provider_key"],
                model_id=str(row["model_id"]),
                display_name=str(row["display_name"]),
                context_window_label=str(
                    row.get("context_window_label") or "128K tokens · Multimodal"
                ),
                supports_vision=bool(row.get("supports_vision", True)),
                enabled_for_users=bool(row.get("enabled_for_users", True)),
                capability=row.get("capability") or "llm",
                supports_tools=bool(row.get("supports_tools", True)),
                is_deprecated=bool(row.get("is_deprecated", False)),
            )
            for row in model_rows
        ]
        # Usuario comun solo ve modelos marcados como visibles para todos
        if not include_hidden:
            catalog = [item for item in catalog if item.enabled_for_users]

        active_secret = secrets_by_provider.get(active_provider)
        active_masked = cls._mask_key(active_secret) if include_hidden else None

        return AiCloudSettingsResponse(
            api_provider=active_provider,
            api_model=active_model,
            api_endpoint=str(settings_row["proxy_endpoint"]),
            auto_fallback_to_local_on_quota=bool(
                settings_row.get("auto_fallback_to_local", True)
            ),
            has_api_key=bool(active_secret),
            api_key_masked=active_masked,
            providers=provider_statuses,
            cloud_catalog=catalog,
            active_live_model_id=cls._resolve_capability_model(
                settings_row.get("active_live_model_id"), model_rows
            ),
            active_stt_model_id=cls._resolve_capability_model(
                settings_row.get("active_stt_model_id"), model_rows
            ),
            active_tts_model_id=cls._resolve_capability_model(
                settings_row.get("active_tts_model_id"), model_rows
            ),
        )

    # GET /ai/settings -> devuelve toda la config filtrada segun si es admin o colaborador
    def get_settings(self, current_user: CurrentUserResponse) -> AiCloudSettingsResponse:
        is_admin = "super_admin" in current_user.roles
        data = self._repository.get_settings_data()
        return self._build_response(data, include_hidden=is_admin)

    # PUT /ai/settings -> valida rol + categorias y persiste todo en las 3 tablas
    def update_settings(
        self,
        current_user: CurrentUserResponse,
        payload: UpdateAiCloudSettingsRequest,
    ) -> AiCloudSettingsResponse:
        self._ensure_super_admin(current_user)
        self._validate_capability_assignment(payload.active_live_model_id, "live", payload.cloud_catalog)
        self._validate_capability_assignment(payload.active_stt_model_id, "stt", payload.cloud_catalog)
        self._validate_capability_assignment(payload.active_tts_model_id, "tts", payload.cloud_catalog)

        # Aca armamos el diccionario snake_case que recibe repository.save_settings_data
        raw_payload = {
            "api_provider": payload.api_provider,
            "api_model": payload.api_model,
            "api_endpoint": payload.api_endpoint,
            "auto_fallback_to_local_on_quota": payload.auto_fallback_to_local_on_quota,
            "api_key": payload.api_key,
            "provider_api_keys": payload.provider_api_keys or {},
            "active_live_model_id": payload.active_live_model_id,
            "active_stt_model_id": payload.active_stt_model_id,
            "active_tts_model_id": payload.active_tts_model_id,
            "cloud_catalog": [
                {
                    "id": item.id,
                    "provider": item.provider,
                    "model_id": item.model_id,
                    "display_name": item.display_name,
                    "context_window_label": item.context_window_label,
                    "supports_vision": item.supports_vision,
                    "enabled_for_users": item.enabled_for_users,
                    "capability": item.capability,
                    "supports_tools": item.supports_tools,
                    "is_deprecated": item.is_deprecated,
                }
                for item in payload.cloud_catalog
            ],
        }
        updated = self._repository.save_settings_data(raw_payload, str(current_user.id))
        return self._build_response(updated, include_hidden=True)

    # POST /ai/test-proxy -> prueba la API Key real contra el proveedor activo y guarda el resultado
    async def test_proxy(self, current_user: CurrentUserResponse) -> TestProxyResponse:
        start = time.perf_counter()
        data = self._repository.get_settings_data()
        active_provider, active_model = self._resolve_active_model(
            data["settings"], data["models"]
        )
        secret = self._find_provider_secret(data["providers"], active_provider)
        if not secret:
            latency_ms = round((time.perf_counter() - start) * 1000, 1)
            return TestProxyResponse(
                ok=False,
                provider=active_provider,
                model=active_model,
                has_api_key=False,
                latency_ms=latency_ms,
                message=f"Falta configurar la API Key Maestra para {active_provider.upper()}.",
                verification_status="unverified",
            )

        result = await self._providers_client.verify_connection(
            active_provider, active_model, secret
        )
        # Solo actualizamos la DB si el proveedor dio una respuesta clara (no si se cayo el wifi)
        if result.status in ("valid", "invalid", "quota_exceeded"):
            self._repository.update_provider_verification(
                active_provider,
                result.status,
                updated_by=str(current_user.id),
            )

        return TestProxyResponse(
            ok=result.ok,
            provider=active_provider,
            model=active_model,
            has_api_key=True,
            latency_ms=result.latency_ms,
            message=result.message,
            verification_status=result.status,
        )

    # POST /ai/providers/{provider}/discover -> explora modelos disponibles SIN guardar clave nueva en DB
    async def discover_models(
        self,
        current_user: CurrentUserResponse,
        provider: CloudProvider,
        payload: DiscoverModelsRequest,
    ) -> DiscoverModelsResponse:
        self._ensure_super_admin(current_user)
        data = self._repository.get_settings_data()

        # Si el admin pego una clave nueva en el input, probamos esa sin guardarla todavia
        draft_key = (payload.api_key or "").strip()
        use_draft = bool(draft_key) and "•" not in draft_key
        key_to_use = draft_key if use_draft else self._find_provider_secret(data["providers"], provider)

        if not key_to_use:
            raise AppError(
                f"Ingresa una API Key de {provider.upper()} o guarda una primero para explorar modelos.",
                code="provider_api_key_missing",
                status_code=400,
            )

        result = await self._providers_client.discover_models(provider, key_to_use)

        # Solo marcamos verificada en Supabase si probamos la llave que YA estaba guardada
        if not use_draft and result.verification_status in ("valid", "invalid", "quota_exceeded"):
            self._repository.update_provider_verification(
                provider,
                result.verification_status,
                updated_by=str(current_user.id),
            )

        # Le avisamos al front cuales de los modelos encontrados ya estan en nuestro catalogo
        enabled_model_ids = {
            str(row["model_id"])
            for row in data["models"]
            if str(row.get("provider_key")) == provider
        }
        annotated_models = [
            item.model_copy(update={"already_enabled": item.model_id in enabled_model_ids})
            for item in result.models
        ]
        return DiscoverModelsResponse(
            provider=provider,
            verification_status=result.verification_status,
            models=annotated_models,
        )

    def _resolve_chat_target(
        self,
        current_user: CurrentUserResponse,
        payload: AiChatRequest,
    ) -> tuple[CloudProvider, str, str]:
        is_admin = "super_admin" in current_user.roles
        data = self._repository.get_settings_data()
        model_rows = data["models"]

        if payload.model_id:
            target = payload.model_id.strip()
            selected = next(
                (
                    row
                    for row in model_rows
                    if (str(row["model_id"]) == target or str(row["id"]) == target)
                    and row.get("capability", "llm") == "llm"
                ),
                None,
            )
            if selected is None:
                raise NotFoundError(
                    f"El modelo '{target}' no está disponible en el catálogo LLM.",
                    code="model_not_found",
                )
            if not bool(selected.get("enabled_for_users", True)) and not is_admin:
                raise ForbiddenError(
                    "Este modelo no está habilitado para tu perfil.",
                    code="model_not_allowed",
                )
            provider: CloudProvider = selected["provider_key"]
            model_id = str(selected["model_id"])
        else:
            provider, model_id = self._resolve_active_model(data["settings"], model_rows)

        secret = self._find_provider_secret(data["providers"], provider)
        if not secret:
            raise ServiceUnavailableError(
                f"No hay API Key configurada para {provider.upper()}.",
                code="provider_api_key_missing",
            )
        return provider, model_id, secret

    # POST /ai/chat -> puente seguro para que cualquier empleado activo chatee con Capri Cloud
    async def chat(
        self,
        current_user: CurrentUserResponse,
        payload: AiChatRequest,
    ) -> AiChatResponse:
        provider, model_id, secret = self._resolve_chat_target(current_user, payload)

        try:
            result = await self._providers_client.generate_chat(
                provider,
                model_id,
                secret,
                payload.messages,
                temperature=payload.temperature,
            )
        except AppError as exc:
            if exc.code == "cloud_quota_exceeded":
                self._repository.update_provider_verification(provider, "quota_exceeded")
            elif exc.code == "provider_auth_invalid":
                self._repository.update_provider_verification(provider, "invalid")
            raise

        return AiChatResponse(
            reply=result.reply,
            provider=provider,
            model_id=model_id,
            latency_ms=result.latency_ms,
        )

    # POST /ai/chat/stream -> streaming SSE para respuesta progresiva y baja latencia de voz
    def stream_chat(
        self,
        current_user: CurrentUserResponse,
        payload: AiChatRequest,
    ) -> tuple[CloudProvider, str, AsyncIterator[str]]:
        provider, model_id, secret = self._resolve_chat_target(current_user, payload)

        async def _iterate_deltas() -> AsyncIterator[str]:
            try:
                async for delta in self._providers_client.stream_chat(
                    provider,
                    model_id,
                    secret,
                    payload.messages,
                    temperature=payload.temperature,
                ):
                    yield delta
            except AppError as exc:
                if exc.code == "cloud_quota_exceeded":
                    self._repository.update_provider_verification(provider, "quota_exceeded")
                elif exc.code == "provider_auth_invalid":
                    self._repository.update_provider_verification(provider, "invalid")
                raise

        return provider, model_id, _iterate_deltas()

    def _resolve_voice_provider_and_model(
        self,
        data: dict[str, Any],
        *,
        capability: ModelCapability,
        requested_model_id: str | None,
        settings_fk_key: str,
        default_gemini_model: str,
        default_openai_model: str,
    ) -> tuple[CloudProvider, str]:
        model_rows: list[dict[str, Any]] = data["models"]
        settings_row: dict[str, Any] = data["settings"]

        if requested_model_id and requested_model_id.strip():
            target = requested_model_id.strip()
            for row in model_rows:
                if str(row["model_id"]) == target or str(row["id"]) == target:
                    return row["provider_key"], str(row["model_id"])

        fk_value = settings_row.get(settings_fk_key)
        if fk_value:
            for row in model_rows:
                if str(row["id"]) == str(fk_value):
                    return row["provider_key"], str(row["model_id"])

        for row in model_rows:
            if row.get("capability") == capability and bool(row.get("enabled_for_users", True)):
                return row["provider_key"], str(row["model_id"])

        active_provider, _ = self._resolve_active_model(settings_row, model_rows)
        if active_provider == "openai":
            return "openai", default_openai_model
        return "gemini", default_gemini_model

    # POST /ai/stt -> transcribe audio de voz a texto con glosario de ingeniería y topónimos
    async def transcribe_speech(
        self,
        current_user: CurrentUserResponse,
        payload: AiSttRequest,
    ) -> AiSttResponse:
        _ = current_user
        data = self._repository.get_settings_data()
        provider, model_id = self._resolve_voice_provider_and_model(
            data,
            capability="stt",
            requested_model_id=payload.model_id,
            settings_fk_key="active_stt_model_id",
            default_gemini_model="gemini-flash-lite-latest",
            default_openai_model="gpt-4o-mini-transcribe",
        )
        secret = self._find_provider_secret(data["providers"], provider)
        if not secret:
            raise ServiceUnavailableError(
                f"No hay API Key configurada para {provider.upper()}.",
                code="provider_api_key_missing",
            )

        result = await self._providers_client.transcribe_audio(
            provider,
            model_id,
            secret,
            payload.audio_base64,
            payload.mime_type,
            glossary_hint=payload.glossary_hint,
        )
        return AiSttResponse(
            transcript=result.transcript,
            provider=provider,
            model_id=result.model_id,
            latency_ms=result.latency_ms,
        )

    # POST /ai/tts -> sintetiza respuesta de Capri con voz neuronal natural (WAV/MP3 Base64)
    # aaaaa
    async def synthesize_speech(
        self,
        current_user: CurrentUserResponse,
        payload: AiTtsRequest,
    ) -> AiTtsResponse:
        _ = current_user
        data = self._repository.get_settings_data()
        provider, model_id = self._resolve_voice_provider_and_model(
            data,
            capability="tts",
            requested_model_id=payload.model_id,
            settings_fk_key="active_tts_model_id",
            default_gemini_model="gemini-2.5-flash-preview-tts",
            default_openai_model="gpt-4o-mini-tts",
        )
        secret = self._find_provider_secret(data["providers"], provider)
        if not secret:
            raise ServiceUnavailableError(
                f"No hay API Key configurada para {provider.upper()}.",
                code="provider_api_key_missing",
            )

        result = await self._providers_client.synthesize_speech(
            provider,
            model_id,
            secret,
            payload.text,
            voice_profile=payload.voice_profile,
        )
        return AiTtsResponse(
            audio_base64=result.audio_base64,
            mime_type=result.mime_type,
            provider=provider,
            model_id=result.model_id,
            voice_name=result.voice_name,
            latency_ms=result.latency_ms,
        )
