


from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.core.container import get_access_service as build_access_service
from app.core.dependencies import CurrentUserDep
from app.modules.access.service import AccessService
from app.modules.access.schemas.accessSchemas import (
    AccessRequest,
    AccessResponde,
    ApproveRequestResponse,
    RejectAccessRequestBody,
    RejectRequestResponse,
    StatusResponse,
    PendingRequestResponse,
)

router = APIRouter(prefix="/access", tags=["access"])


def get_access_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> AccessService:
    return build_access_service(settings)


AccessServiceDep = Annotated[AccessService, Depends(get_access_service)]


@router.get("/status")
async def get_access_status(
    user: CurrentUserDep,
    service: AccessServiceDep,
) -> StatusResponse:
    return service.verify_status(user)


@router.post(
    "/save",
    response_model=AccessResponde,
    summary="Guardar solicitud de acceso al sistema",
)
async def save_access_request(
    bebita: CurrentUserDep,
    access_request: AccessRequest,
    service: AccessServiceDep,
) -> AccessResponde:
    return service.create_access_request(bebita, access_request)


@router.get(
    "/access_requests",
    response_model=list[PendingRequestResponse],
)
async def get_access_requests(
    claims: CurrentUserDep,
    service: AccessServiceDep,
):
    return service.get_access_request(claims)


@router.post(
    "/access_requests/{request_id}/approve",
    response_model=ApproveRequestResponse,
    summary="Aprobar solicitud de ingreso y asignar rol viewer",
)
async def approve_access_request(
    request_id: UUID,
    claims: CurrentUserDep,
    service: AccessServiceDep,
) -> ApproveRequestResponse:
    return service.approve_access_request(claims, request_id)


@router.post(
    "/access_requests/{request_id}/reject",
    response_model=RejectRequestResponse,
    summary="Rechazar solicitud de ingreso",
)
async def reject_access_request(
    request_id: UUID,
    body: RejectAccessRequestBody,
    claims: CurrentUserDep,
    service: AccessServiceDep,
) -> RejectRequestResponse:
    return service.reject_access_request(claims, request_id, body.reason.strip())




