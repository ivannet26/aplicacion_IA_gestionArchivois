"""Schemas Pydantic para configuración corporativa de modelos IA Cloud."""

from __future__ import annotations
from typing import Literal # <- Prohibe cualquier string fuera de lo permitidos, es el espejo
# de CHECK ,y alias pues sirve para identificarlo con un nombre diferente al que guardas, por ejemplo 
# si en tu bd estas usando camelCase pero en tu backend usas snake_case y no quieres estar cambiando uno 
# o el otro usas alias para que coincidan.
from datetime import datetime 
from pydantic import BaseModel, ConfigDict, Field

CloudProvider = Literal["gemini", "openai", "anthropic"]
ModelCapability = Literal["llm","live","stt","tts"]
VerificationStatus = Literal["unverified", "valid", "invalid", "quota_exceeded"]
VoiceProfileId = Literal["capri-es", "jarvis-es", "clara-es"]



class CloudModelCatalogItemSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(..., min_length=1, max_length=120)
    provider: CloudProvider
    model_id: str = Field(..., alias="modelId", min_length=1, max_length=120)
    display_name: str = Field(..., alias="displayName", min_length=1, max_length=160)
    context_window_label: str = Field(
        default="128K tokens · Multimodal",
        alias="contextWindowLabel",
        max_length=120,
    )
    supports_vision: bool = Field(default=True, alias="supportsVision")
    enabled_for_users: bool = Field(default=True, alias="enabledForUsers")
    capability: ModelCapability = "llm"
    supports_tools: bool = Field(default= True, alias = "supportsTools")
    is_deprecated: bool = Field(default=False, alias="isDeprecated")

class AiProviderStatusSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    provider_key: CloudProvider = Field(..., alias="providerKey")
    display_name: str = Field(..., alias="displayName")
    has_api_key: bool = Field(..., alias="hasApiKey")
    api_key_masked: str | None = Field(default=None, alias="apiKeyMasked")
    verification_status: VerificationStatus = Field(default='unverified', alias="verificationStatus")
    last_verified_at: datetime | None = Field(default=None,alias="lastVerifiedAt")

class AiCloudSettingsResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    api_provider: CloudProvider = Field(..., alias="apiProvider")
    api_model: str = Field(..., alias="apiModel")
    api_endpoint: str = Field(..., alias="apiEndpoint")
    auto_fallback_to_local_on_quota: bool = Field(..., alias="autoFallbackToLocalOnQuota")
    has_api_key: bool = Field(..., alias="hasApiKey")
    api_key_masked: str | None = Field(default=None, alias="apiKeyMasked")
    providers: list[AiProviderStatusSchema] = Field(default_factory=list)
    cloud_catalog: list[CloudModelCatalogItemSchema] = Field(..., alias="cloudCatalog")
    active_live_model_id: str | None = Field(default=None, alias="activeLiveModelId")
    active_stt_model_id: str | None = Field(default=None, alias="activeSttModelId")
    active_tts_model_id: str | None = Field(default=None,alias="activeTtsModelId")


class UpdateAiCloudSettingsRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    api_provider: CloudProvider = Field(..., alias="apiProvider")
    api_model: str = Field(..., alias="apiModel", min_length=1, max_length=120)
    api_endpoint: str = Field(..., alias="apiEndpoint", min_length=1, max_length=300)
    auto_fallback_to_local_on_quota: bool = Field(
        default=True,
        alias="autoFallbackToLocalOnQuota",
    )
    api_key: str | None = Field(default=None, alias="apiKey", max_length=500)
    provider_api_keys: dict[CloudProvider, str] | None = Field(
        default=None,
        alias="providerApiKeys",
    )
    cloud_catalog: list[CloudModelCatalogItemSchema] = Field(
        ...,
        alias="cloudCatalog",
        min_length=1,
    )
    active_live_model_id: str | None = Field(default=None, alias="activeLiveModelId")
    active_stt_model_id: str | None = Field(default=None, alias="activeSttModelId")
    active_tts_model_id: str | None = Field(default=None, alias="activeTtsModelId")


class TestProxyResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    ok: bool
    provider: CloudProvider
    model: str
    has_api_key: bool = Field(..., alias="hasApiKey")
    latency_ms: float = Field(..., alias="latencyMs")
    message: str
    verification_status: VerificationStatus = Field(
        default="unverified",
        alias="verificationStatus"
    )

# schemas para descubrir modelos y para chatear

class DiscoverModelsRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    api_key: str | None = Field(default=None, alias="apiKey", max_length=500)

class DiscoveredModelItemSchema(BaseModel):
    model_config = ConfigDict(populate_by_name = True)
    model_id: str = Field(..., alias="modelId")
    display_name: str = Field(...,alias="displayName")
    capability: ModelCapability
    context_window_label: str = Field(..., alias="contextWindowLabel")
    supports_vision: bool = Field(default=False,alias="supportsVision")
    supports_tools: bool = Field(default=False, alias="supportsTools")
    is_deprecated: bool = Field(default=False, alias="isDeprecated")
    already_enabled: bool = Field(default=False, alias="alreadyEnabled")

class DiscoverModelsResponse(BaseModel):
    model_config= ConfigDict(populate_by_name=True)
    provider: CloudProvider
    verification_status: VerificationStatus = Field(...,
                                                   alias="verificationStatus")
    # el default factory crea una lista propia por instancia. ya que si solo pones 
    #  = [] <- todas las instancias compartirian una misma lista 
    models: list[DiscoveredModelItemSchema] = Field(default_factory=list)

class ChatMessageSchema(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(..., min_length=1, max_length=32000)

class AiChatRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    messages: list[ChatMessageSchema] = Field(..., min_length=1, max_length=50)
    model_id: str | None = Field(default=None, alias="modelId", max_length=120)
    temperature: float = Field(default=0.3, ge=0.0, le=2.0)

class AiChatResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    reply: str
    provider: CloudProvider
    model_id: str = Field(..., alias="modelId")
    latency_ms: float = Field(..., alias="latencyMs")


class AiSttRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    audio_base64: str = Field(..., alias="audioBase64", min_length=16, max_length=15_000_000)
    mime_type: str = Field(default="audio/webm", alias="mimeType", max_length=80)
    glossary_hint: str | None = Field(default=None, alias="glossaryHint", max_length=1500)
    model_id: str | None = Field(default=None, alias="modelId", max_length=120)


class AiSttResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    transcript: str
    provider: CloudProvider
    model_id: str = Field(..., alias="modelId")
    latency_ms: float = Field(..., alias="latencyMs")


class AiTtsRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    text: str = Field(..., min_length=1, max_length=4000)
    voice_profile: VoiceProfileId = Field(default="capri-es", alias="voiceProfile")
    model_id: str | None = Field(default=None, alias="modelId", max_length=120)


class AiTtsResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    audio_base64: str = Field(..., alias="audioBase64")
    mime_type: str = Field(default="audio/wav", alias="mimeType")
    provider: CloudProvider
    model_id: str = Field(..., alias="modelId")
    voice_name: str = Field(..., alias="voiceName")
    latency_ms: float = Field(..., alias="latencyMs")
 

