"""
Normalizer específico para usuarios de Azure Entra ID.
Enriquece con metadata derivada del contexto de Azure.
"""
import logging

from app.models.user import NormalizedUser, ProviderType
from app.normalizers.base import BaseNormalizer, NormalizationResult

logger = logging.getLogger(__name__)

# Roles de Azure que implican permisos críticos
AZURE_CRITICAL_ROLES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "Security Administrator",
    "User Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
    "Exchange Administrator",
    "SharePoint Administrator",
    "Intune Administrator",
    "Compliance Administrator",
}


class AzureNormalizer(BaseNormalizer):
    """
    Normaliza y enriquece usuarios de Azure Entra ID.
    Agrega clasificación de roles críticos y detección de service accounts.
    """

    @property
    def provider_type(self) -> ProviderType:
        return ProviderType.AZURE

    def normalize(self, user: NormalizedUser) -> NormalizationResult:
        """Normaliza un usuario de Azure Entra ID."""
        warnings = self._build_warnings(user)
        is_service_account = self._is_service_account(user)

        # Enriquecer roles — identificar cuáles son críticos
        enriched_roles = list(user.roles)
        critical_roles_found = [r for r in user.roles if r in AZURE_CRITICAL_ROLES]

        if critical_roles_found:
            logger.debug(
                "Azure — usuario %s tiene roles críticos: %s",
                user.email, critical_roles_found,
            )

        # Advertencia si cuenta deshabilitada tiene roles administrativos
        if user.account_status.value == "disabled" and self._has_admin_role(user.roles):
            warnings.append(
                f"Cuenta deshabilitada con roles administrativos: {', '.join(user.roles)}"
            )

        return NormalizationResult(
            user=user,
            is_service_account=is_service_account,
            warnings=warnings,
            enriched_roles=enriched_roles,
        )
