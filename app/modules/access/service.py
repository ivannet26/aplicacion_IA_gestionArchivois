


from __future__ import annotations

from uuid import UUID

from app.core.exceptions import ForbiddenError
from app.modules.access.ports import AccessRepositoryPort
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse, ProfileStatus
from app.modules.access.schemas.accessSchemas import (
    AccessRequest,
    AccessResponde,
    ApproveRequestResponse,
    PendingRequestResponse,
    RejectRequestResponse,
    StatusResponse,
)
###
# email: str
# full_name: str
# requested_at: datetime
#  ###


# la idea es recibir la solicitud de acceso y guardarla en la base de datos, luego enviar un correo al administrador para que apruebe o rechace la solicitud.
class AccessService:


    def __init__(self, repository: AccessRepositoryPort | None = None) -> None:
        if repository is None:
            from app.core.container import get_access_repository

            repository = get_access_repository()
        self._repo: AccessRepositoryPort = repository



    def verify_status(self, claims: CurrentUserResponse) -> StatusResponse:
        id_berracaso = str(claims.id)
        status = self._repo.have_a_requests(id_berracaso)
        has_r = False
        fs = 'none'
        if status is not None:
            has_r = True
            fs = status[0]["status"]
        data = StatusResponse(
            has_request=has_r,
            status=fs
        )
        return data;


    def create_access_request(self, claims: CurrentUserResponse, access_request: AccessRequest) -> AccessResponde:

        # verificar si el usuario ya tiene un perfil en la base de datos
        id_berraco = str(claims.id)
        profile = self._repo.have_a_requests(id_berraco);
        if profile is not None:
            raise ForbiddenError(
                "Ya existe un perfil registrado para esta cuenta en GM Ingenieros.",
                code="profile_already_exists",
            );
        

    
        # crear la solicitud de aceso en la base de datos.
        saved_request = self._repo.save_access_request(id_berraco,access_request);
        
        if saved_request is None:
            raise ForbiddenError(
                "No se pudo guardar la solicitud de acceso en la base de datos.",                  
                code="access_request_save_failed",
            );

        return AccessResponde(message="Solicitud de acceso creada exitosamente.");



        # el repositorio ya esta creado, falta la verificacion osea crear  el serviceee
        # la chamba es verificar que sea un usuario activo y con rol de administrador. 
    def get_access_request(self, claims: CurrentUserResponse) -> list[PendingRequestResponse]:                           
        self._ensure_request_manager(claims)

        list_requests = self._repo.list_access_request() or []
        return [PendingRequestResponse.model_validate(item) for item in list_requests]

    def approve_access_request(self, claims: CurrentUserResponse, request_id: UUID) -> ApproveRequestResponse:
        self._ensure_request_manager(claims)

        result = self._repo.approve_access_request(request_id, claims.id)
        return ApproveRequestResponse(
            message="Solicitud aprobada y cuenta activada con rol de consulta.",
            request_id=str(result.get("request_id", request_id)),
            role=str(result.get("role", "viewer")),
        )

    def reject_access_request(self, claims: CurrentUserResponse, request_id: UUID, reason: str) -> RejectRequestResponse:
        self._ensure_request_manager(claims)

        result = self._repo.reject_access_request(request_id, claims.id, reason)
        return RejectRequestResponse(
            message="Solicitud rechazada. El motivo quedó registrado.",
            request_id=str(result.get("request_id", request_id)),
            status=str(result.get("status", "rejected")),
        )


        #wtf verifica que seas super_admin o que el usuario activo sea SUPER ADMIN
    @staticmethod
    def _ensure_request_manager(user: CurrentUserResponse) -> None:
        if (
            user.status is not ProfileStatus.ACTIVE
            or ("super_admin" not in user.roles and "solicitudes" not in user.modules)
        ):
            raise ForbiddenError(
                "Tu rol no tiene permiso para gestionar solicitudes de acceso.",
                code="module_access_denied",
            )
