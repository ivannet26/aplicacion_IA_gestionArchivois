"""Puertos de dominio (contratos) para configuración IA Cloud y proveedores externos."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from app.modules.ai_settings.schemas import (
    ChatMessageSchema,
    CloudProvider,
    VerificationStatus,
    VoiceProfileId,
)

if TYPE_CHECKING:
    from app.modules.ai_settings.providers_client import (
        ProviderChatResult,
        ProviderDiscoveryResult,
        ProviderSttResult,
        ProviderTtsResult,
        ProviderVerificationResult,
    )


@runtime_checkable
class AiSettingsRepositoryPort(Protocol):
    """Contrato de persistencia para configuración global, proveedores y catálogo IA."""

    def get_settings_data(self) -> dict[str, Any]: ...

    def save_settings_data(
        self,
        payload: dict[str, Any],
        updated_by: str | None = None,
    ) -> dict[str, Any]: ...

    def update_provider_verification(
        self,
        provider_key: CloudProvider,
        status: VerificationStatus,
        *,
        updated_by: str | None = None,
    ) -> datetime | None: ...


@runtime_checkable
class AiProvidersClientPort(Protocol):
    """Contrato cliente para consultar APIs externas de IA (Gemini, OpenAI, Anthropic)."""

    async def verify_connection(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
    ) -> ProviderVerificationResult: ...

    async def discover_models(
        self,
        provider: CloudProvider,
        api_key: str,
    ) -> ProviderDiscoveryResult: ...

    async def generate_chat(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        messages: list[ChatMessageSchema],
        *,
        temperature: float = 0.2,
    ) -> ProviderChatResult: ...

    def stream_chat(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        messages: list[ChatMessageSchema],
        *,
        temperature: float = 0.2,
    ) -> AsyncIterator[str]: ...

    async def transcribe_audio(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        audio_base64: str,
        mime_type: str,
        *,
        glossary_hint: str | None = None,
    ) -> ProviderSttResult: ...

    async def synthesize_speech(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        text: str,
        *,
        voice_profile: VoiceProfileId = "capri-es",
    ) -> ProviderTtsResult: ...
