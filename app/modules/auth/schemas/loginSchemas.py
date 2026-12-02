"""Schemas Pydantic del módulo de autenticación y perfiles (Fase 2)."""

from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, Field, field_validator


class ProfileStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    ACTIVE = "active"
    REJECTED = "rejected"
    SUSPENDED = "suspended"


class CurrentUserResponse(BaseModel):
    """Perfil e identidad actual validados por FastAPI contra Supabase DB."""

    id: UUID
    email: str | None = None
    full_name: str
    avatar_url: str | None = None
    status: ProfileStatus
    roles: list[str] = Field(default_factory=list)
    modules: list[str] = Field(default_factory=list)
    approved_by: UUID | None = None
    approved_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ProfileAvatarUpdateRequest(BaseModel):
    avatar_url: str | None = Field(..., max_length=2_800_000)

    @field_validator("avatar_url")
    @classmethod
    def validate_avatar_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        match = re.fullmatch(
            r"data:image/(?:png|jpeg|webp|gif);base64,([A-Za-z0-9+/]+={0,2})",
            value,
        )
        if not match:
            raise ValueError("La imagen debe ser PNG, JPEG, WEBP o GIF en formato base64.")
        try:
            image_bytes = base64.b64decode(match.group(1), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("El contenido de la imagen no es válido.") from None
        if not image_bytes or len(image_bytes) > 2 * 1024 * 1024:
            raise ValueError("La imagen debe pesar como máximo 2 MB.")
        return value



class ActiveSessionResponse(BaseModel):
    """Confirmación de sesión activa y autorizada para operar en GM."""

    authenticated: bool = True
    user: CurrentUserResponse
