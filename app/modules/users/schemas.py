"""Schemas for administrative user and access-decision views."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.modules.auth.schemas.loginSchemas import ProfileStatus
from app.modules.auth.permissions import DASHBOARD_MODULES, REQUIRED_MODULES


class AdminUserRecord(BaseModel):
    id: UUID
    full_name: str
    email: str | None
    avatar_url: str | None = None
    status: ProfileStatus
    roles: list[str]
    module_keys: list[str] = Field(default_factory=list)
    created_at: datetime


class AccessDecisionRecord(BaseModel):
    id_request: UUID
    user_id: UUID
    full_name: str
    email: str | None
    message: str
    status: str
    created_at: datetime
    reviewed_by: UUID | None
    reviewer_name: str | None
    reviewed_at: datetime | None
    rejection_reason: str | None


class AdminRoleRecord(BaseModel):
    name: str
    module_keys: list[str]


class DashboardModuleRecord(BaseModel):
    key: str
    label: str


class SetUserRolesRequest(BaseModel):
    role_names: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("role_names")
    @classmethod
    def normalize_role_names(cls, values: list[str]) -> list[str]:
        normalized = sorted({value.strip() for value in values if value.strip()})
        if "super_admin" in normalized:
            raise ValueError("El rol super_admin no se puede asignar desde este panel.")
        return normalized


class SetRoleModulesRequest(BaseModel):
    module_keys: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("module_keys")
    @classmethod
    def normalize_module_keys(cls, values: list[str]) -> list[str]:
        normalized = sorted({value.strip() for value in values if value.strip()})
        invalid = set(normalized).difference(DASHBOARD_MODULES)
        if invalid:
            raise ValueError("La solicitud contiene módulos no reconocidos.")
        return sorted(set(normalized).union(REQUIRED_MODULES))


class SetUserModulesRequest(BaseModel):
    module_keys: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("module_keys")
    @classmethod
    def normalize_module_keys(cls, values: list[str]) -> list[str]:
        normalized = sorted({value.strip() for value in values if value.strip()})
        invalid = set(normalized).difference(DASHBOARD_MODULES)
        if invalid:
            raise ValueError("La solicitud contiene módulos no reconocidos.")
        return sorted(set(normalized).union(REQUIRED_MODULES))
