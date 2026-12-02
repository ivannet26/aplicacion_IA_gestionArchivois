"""Stable keys shared by dashboard navigation and role-module permissions."""

DASHBOARD_MODULES: tuple[str, ...] = (
    "inicio",
    "proyectos",
    "documentos",
    "workspace",
    "solicitudes",
    "asistente",
    "herramientas",
    "historial",
    "configuracion",
    "perfil",
)

REQUIRED_MODULES: tuple[str, ...] = ("inicio", "perfil")
