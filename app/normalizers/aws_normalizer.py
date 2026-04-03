"""
Normalizer específico para usuarios de AWS IAM.
Enriquece con clasificación de políticas críticas y detección de service accounts.
"""
import logging

from app.models.user import NormalizedUser, ProviderType
from app.normalizers.base import BaseNormalizer, NormalizationResult

logger = logging.getLogger(__name__)

# Políticas AWS que otorgan acceso administrativo o crítico
AWS_CRITICAL_POLICIES = {
    "AdministratorAccess",
    "IAMFullAccess",
    "PowerUserAccess",
    "SecurityAudit",
    "AWSOrganizationsFullAccess",
    "AWSAccountManagementFullAccess",
}

# Grupos que implican permisos elevados
AWS_ADMIN_GROUPS = {
    "Administrators",
    "AdminGroup",
    "SystemAdmins",
    "NetworkAdmins",
    "DatabaseAdmins",
}


class AWSNormalizer(BaseNormalizer):
    """
    Normaliza y enriquece usuarios de AWS IAM.
    Clasifica políticas críticas y detecta excesos de permisos.
    """

    @property
    def provider_type(self) -> ProviderType:
        return ProviderType.AWS

    def normalize(self, user: NormalizedUser) -> NormalizationResult:
        """Normaliza un usuario de AWS IAM."""
        warnings = self._build_warnings(user)
        is_service_account = self._is_service_account(user)

        # En AWS, los "roles" son grupos y los "permissions" son políticas
        enriched_roles = list(user.roles)

        # Detectar políticas críticas adjuntas
        critical_policies = [p for p in user.permissions if p in AWS_CRITICAL_POLICIES]
        if critical_policies:
            logger.debug(
                "AWS — usuario %s tiene políticas críticas: %s",
                user.email, critical_policies,
            )
            enriched_roles.extend([f"[CRITICAL_POLICY] {p}" for p in critical_policies])

        # Detectar pertenencia a grupos admin
        admin_groups = [g for g in user.roles if g in AWS_ADMIN_GROUPS]
        if admin_groups:
            warnings.append(f"Miembro de grupos administrativos: {', '.join(admin_groups)}")

        # Advertencia por exceso de políticas
        total_permissions = len(user.permissions)
        if total_permissions > 5:
            warnings.append(
                f"Exceso de políticas adjuntas directamente: {total_permissions} políticas"
            )

        return NormalizationResult(
            user=user,
            is_service_account=is_service_account,
            warnings=warnings,
            enriched_roles=enriched_roles,
        )
