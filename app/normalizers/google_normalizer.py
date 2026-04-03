"""
Normalizer específico para usuarios de Google Workspace.
Enriquece con clasificación de roles de admin y estado de MFA.
"""
import logging

from app.models.user import AccountStatus, NormalizedUser, ProviderType
from app.normalizers.base import BaseNormalizer, NormalizationResult

logger = logging.getLogger(__name__)

# IDs de roles de admin en Google Workspace
GOOGLE_ADMIN_ROLE_IDS = {
    "_SEED_ADMIN_ROLE",   # Super Admin
    "SUPER_ADMIN",
    "_GROUPS_ADMIN_ROLE",
    "_USER_MANAGEMENT_ADMIN_ROLE",
    "_HELP_DESK_ADMIN_ROLE",
    "_SERVICES_ADMIN_ROLE",
}

GOOGLE_ROLE_NAMES = {
    "_SEED_ADMIN_ROLE": "Super Admin",
    "SUPER_ADMIN": "Super Admin",
    "_GROUPS_ADMIN_ROLE": "Groups Admin",
    "_USER_MANAGEMENT_ADMIN_ROLE": "User Management Admin",
    "_HELP_DESK_ADMIN_ROLE": "Help Desk Admin",
    "_SERVICES_ADMIN_ROLE": "Services Admin",
}


class GoogleNormalizer(BaseNormalizer):
    """
    Normaliza y enriquece usuarios de Google Workspace.
    Traduce IDs de roles a nombres legibles y detecta admins sin 2SV.
    """

    @property
    def provider_type(self) -> ProviderType:
        return ProviderType.GOOGLE

    def normalize(self, user: NormalizedUser) -> NormalizationResult:
        """Normaliza un usuario de Google Workspace."""
        warnings = self._build_warnings(user)
        is_service_account = self._is_service_account(user)

        # Traducir IDs de roles a nombres legibles
        enriched_roles = [
            GOOGLE_ROLE_NAMES.get(role_id, role_id)
            for role_id in user.roles
        ]

        # Advertencia: admin sin 2SV (2-Step Verification = MFA en Google)
        is_admin = any(role_id in GOOGLE_ADMIN_ROLE_IDS for role_id in user.roles)
        if is_admin and not user.mfa_enabled:
            warnings.append("Admin de Google Workspace sin 2-Step Verification activo")

        # Advertencia: cuenta suspendida con roles admin
        if user.account_status == AccountStatus.DISABLED and is_admin:
            warnings.append(
                "Cuenta suspendida con roles administrativos activos — revisar inmediatamente"
            )

        return NormalizationResult(
            user=user,
            is_service_account=is_service_account,
            warnings=warnings,
            enriched_roles=enriched_roles,
        )
