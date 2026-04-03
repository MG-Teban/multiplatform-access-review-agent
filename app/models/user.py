"""
Modelo central de usuario normalizado.
Representa un usuario después de pasar por el Normalizer Layer.
Formato común independiente del proveedor cloud.
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class ProviderType(str, Enum):
    """Proveedores de identidad soportados."""
    AZURE = "azure"
    AWS = "aws"
    GOOGLE = "google"
    MOCK = "mock"  # Para desarrollo y testing


class AccountStatus(str, Enum):
    """Estado de la cuenta del usuario."""
    ACTIVE = "active"
    DISABLED = "disabled"
    UNKNOWN = "unknown"


@dataclass
class NormalizedUser:
    """
    Representación unificada de un usuario entre todos los proveedores.
    Generado por el Normalizer Layer a partir de datos crudos de cada API.

    Este es el contrato de datos que fluye por todo el pipeline:
    Normalizer → Analyzer → Risk Engine → Report Engine
    """
    user_id: str                          # ID único en el proveedor
    email: str                            # Email principal
    display_name: str                     # Nombre visible
    provider: ProviderType                # Cloud de origen
    roles: list[str]                      # Roles asignados
    permissions: list[str]               # Permisos individuales
    account_status: AccountStatus         # Estado de la cuenta
    mfa_enabled: bool                     # Tiene MFA activo
    collected_at: datetime                # Cuándo se recopiló este dato
    last_login: Optional[datetime] = None # Último inicio de sesión (puede ser None)
    department: Optional[str] = None      # Departamento (si disponible)
    manager: Optional[str] = None        # Email del manager (si disponible)
    raw: Optional[dict] = None           # Respuesta original del proveedor

    def days_since_login(self) -> Optional[int]:
        """Calcula días desde el último login. Retorna None si no hay registro."""
        if self.last_login is None:
            return None
        delta = datetime.utcnow() - self.last_login.replace(tzinfo=None)
        return delta.days

    def is_inactive(self, threshold_days: int = 90) -> bool:
        """Retorna True si el usuario no ha hecho login en más de threshold_days días."""
        days = self.days_since_login()
        if days is None:
            return True  # Sin registro de login → asumir inactivo
        return days > threshold_days

    def has_admin_role(self) -> bool:
        """Detecta si el usuario tiene algún rol administrativo."""
        admin_keywords = ["admin", "administrator", "global", "owner", "root", "superuser"]
        return any(
            keyword in role.lower()
            for role in self.roles
            for keyword in admin_keywords
        )

    def to_dict(self) -> dict:
        """Serializa a diccionario para reportes y logs."""
        return {
            "user_id": self.user_id,
            "email": self.email,
            "display_name": self.display_name,
            "provider": self.provider.value,
            "roles": self.roles,
            "permissions": self.permissions,
            "account_status": self.account_status.value,
            "mfa_enabled": self.mfa_enabled,
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "days_since_login": self.days_since_login(),
            "department": self.department,
            "manager": self.manager,
            "collected_at": self.collected_at.isoformat(),
        }
