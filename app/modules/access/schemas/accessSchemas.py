# esquema de lo que va venir en una solicitud de acceso al sistema.

# que se supone va enviar la web 


from __future__ import annotations
from datetime import datetime
from typing import Literal
from pydantic import AliasChoices, BaseModel, EmailStr, Field, field_validator



# La idea es que al usuario le aparezca un formulario donde pueda:
# Visualizar su perfil y su estado de cuenta (pendiente de aprobación, activo, suspendido, rechazado).
# Enviar una solicitud de acceso al sistema (si su estado es pendiente de aprobación).

class AccessRequest(BaseModel):

    """Esquema de solicitud de acceso al sistema."""

    email: EmailStr = Field(..., description="Correo electrónico del usuario solicitante.")
    full_name: str = Field(..., description="Nombre completo del usuario solicitante.")
    requested_at: datetime = Field(default_factory=datetime.utcnow, description="Fecha y hora de la solicitud.")
    message: str = Field(default="pending", description="Descripción de la solicitud.")


class AccessResponde(BaseModel):

    message: str = Field(..., description="Mensaje de respuesta a la solicitud de acceso.")


class InsertRequest(BaseModel):
    user_id: str = Field(..., description="user id")
    message: str
    status: Literal["pending"] = "pending"



class StatusResponse(BaseModel):
    has_request: bool
    status: str




# esto es lo que necesita 
# class RequerimentPendingApplications(BaseModel):
# esto es lo que responde


class PendingRequestResponse(BaseModel):
    id_request:str
    user_id: str
    full_name: str = Field(validation_alias=AliasChoices("full_name", "fullname"))
    email: str = Field(validation_alias='emailxd', serialization_alias='email')
    message: str
    created_at: str = Field(validation_alias='created', serialization_alias='created_at')


class VerifyResponse(BaseModel):
    status: str
    role: str


class ApproveRequestResponse(BaseModel):
    message: str
    request_id: str
    role: str


class RejectAccessRequestBody(BaseModel):
    reason: str = Field(min_length=3, max_length=500)

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 3:
            raise ValueError("El motivo debe tener al menos 3 caracteres")
        return normalized


class RejectRequestResponse(BaseModel):
    message: str
    request_id: str
    status: str
