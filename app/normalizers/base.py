"""
Normalizer Layer — validación, limpieza y enriquecimiento de NormalizedUser.
Actúa como segunda etapa del pipeline, después de los collectors.
Garantiza que los datos que llegan al Analyzer son consistentes y completos.

Responsabilidades:
  - Validar campos obligatorios
  - Limpiar datos inconsistentes entre proveedores
  - Enriquecer con metadata derivada (ej: is_service_account)
  - Detectar y marcar datos faltantes
"""
import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional

from app.models.user import AccountStatus, NormalizedUser, ProviderType

logger = logging.getLogger(__name__)

# Patrones para detectar service accounts (no aplican las mismas reglas de MFA)
SERVICE_ACCOUNT_PATTERNS = [
    r"service[.\-_]?account",
    r"svc[.\-_]",
    r"\.sa$",
    r"ci[.\-_]",
    r"bot$",
    r"automation",
    r"pipeline",
    r"deploy",
]

# Roles que siempre se consideran administrativos
ADMIN_ROLE_PATTERNS = [
    r"admin",
    r"administrator",
    r"global",
    r"owner",
    r"root",
    r"superuser",
    r"super.admin",
    r"privileged",
]


@dataclass
class NormalizationResult:
    """Resultado del proceso de normalización para un usuario."""
    user: NormalizedUser
    is_service_account: bool = False
    warnings: list[str] = field(default_factory=list)
    enriched_roles: list[str] = field(default_factory=list)


class BaseNormalizer(ABC):
    """
    Interfaz base del Normalizer Layer.
    Cada proveedor tiene su normalizer específico que hereda de esta clase.
    """

    @property
    @abstractmethod
    def provider_type(self) -> ProviderType:
        ...

    @abstractmethod
    def normalize(self, user: NormalizedUser) -> NormalizationResult:
        """
        Normaliza y enriquece un NormalizedUser.
        Implementado por cada subclase según las particularidades del proveedor.
        """
        ...

    def normalize_batch(self, users: list[NormalizedUser]) -> list[NormalizationResult]:
        """Normaliza una lista de usuarios, omitiendo los que fallen."""
        results = []
        for user in users:
            try:
                result = self.normalize(user)
                results.append(result)
            except Exception as exc:
                logger.warning(
                    "Error normalizando usuario %s (%s): %s",
                    user.email, self.provider_type.value, str(exc),
                )
        return results

    # ------------------------------------------------------------------
    # Helpers compartidos entre todos los normalizers
    # ------------------------------------------------------------------

    def _is_service_account(self, user: NormalizedUser) -> bool:
        """Detecta si el usuario es una service account por su email o nombre."""
        identifiers = [user.email.lower(), user.display_name.lower()]
        return any(
            re.search(pattern, identifier, re.IGNORECASE)
            for identifier in identifiers
            for pattern in SERVICE_ACCOUNT_PATTERNS
        )

    def _has_admin_role(self, roles: list[str]) -> bool:
        """Verifica si algún rol es administrativo."""
        return any(
            re.search(pattern, role, re.IGNORECASE)
            for role in roles
            for pattern in ADMIN_ROLE_PATTERNS
        )

    def _validate_email(self, email: str) -> Optional[str]:
        """Valida y limpia el email. Retorna None si es inválido."""
        email = email.strip().lower()
        if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return email
        return None

    def _build_warnings(self, user: NormalizedUser) -> list[str]:
        """Genera advertencias sobre datos faltantes o inconsistentes."""
        warnings = []

        if not user.email or not self._validate_email(user.email):
            warnings.append(f"Email inválido o faltante: '{user.email}'")

        if user.last_login is None:
            warnings.append("Sin registro de último login — se asume inactivo")

        if user.account_status == AccountStatus.UNKNOWN:
            warnings.append("Estado de cuenta desconocido")

        return warnings
