"""
Mock Collector — datos realistas para desarrollo y testing.
Simula usuarios de Azure, AWS y Google con distintos perfiles de riesgo.
Activar con use_mock=True en el request o variable de entorno USE_MOCK=true.

Perfiles incluidos:
  - Usuario normal activo con MFA → LOW risk
  - Usuario admin sin MFA → HIGH risk
  - Usuario inactivo > 90 días → HIGH risk
  - Usuario con permisos excesivos → MEDIUM risk
  - Cuenta deshabilitada con roles → HIGH risk
  - Usuario recién creado → LOW risk
"""
import logging
from datetime import datetime, timedelta
from typing import Any

from app.collectors.base import BaseCollector
from app.models.user import AccountStatus, NormalizedUser, ProviderType

logger = logging.getLogger(__name__)

# Fecha base para calcular tiempos relativos
_NOW = datetime.utcnow()


def _days_ago(days: int) -> datetime:
    return _NOW - timedelta(days=days)


# ----------------------------------------------------------------
# Dataset de usuarios mock — cubre todos los casos de riesgo
# ----------------------------------------------------------------

MOCK_AZURE_USERS: list[dict[str, Any]] = [
    {
        "id": "azure-001",
        "displayName": "Maria Garcia",
        "mail": "mgarcia@empresa.com",
        "accountEnabled": True,
        "department": "Engineering",
        "signInActivity": {"lastSignInDateTime": _days_ago(5).isoformat() + "Z"},
        "_directory_roles": ["Reader"],
        "_mfa": True,
    },
    {
        "id": "azure-002",
        "displayName": "John Admin",
        "mail": "jadmin@empresa.com",
        "accountEnabled": True,
        "department": "IT",
        "signInActivity": {"lastSignInDateTime": _days_ago(2).isoformat() + "Z"},
        "_directory_roles": ["Global Administrator", "Security Administrator"],
        "_mfa": False,  # RIESGO: admin sin MFA
    },
    {
        "id": "azure-003",
        "displayName": "Carlos Ramirez",
        "mail": "cramirez@empresa.com",
        "accountEnabled": True,
        "department": "Finance",
        "signInActivity": {"lastSignInDateTime": _days_ago(120).isoformat() + "Z"},  # INACTIVO
        "_directory_roles": ["User Administrator"],
        "_mfa": True,
    },
    {
        "id": "azure-004",
        "displayName": "Sandra Lee (Offboarded)",
        "mail": "slee@empresa.com",
        "accountEnabled": False,  # DESHABILITADA
        "department": "HR",
        "signInActivity": {"lastSignInDateTime": _days_ago(200).isoformat() + "Z"},
        "_directory_roles": ["Global Administrator"],  # RIESGO: deshabilitada con rol admin
        "_mfa": False,
    },
    {
        "id": "azure-005",
        "displayName": "New Employee",
        "mail": "newuser@empresa.com",
        "accountEnabled": True,
        "department": "Sales",
        "signInActivity": {"lastSignInDateTime": _days_ago(1).isoformat() + "Z"},
        "_directory_roles": ["Reader"],
        "_mfa": True,
    },
]

MOCK_AWS_USERS: list[dict[str, Any]] = [
    {
        "UserId": "aws-001",
        "UserName": "alice.ops",
        "accountEnabled": True,
        "_groups": ["Operations", "ReadOnly"],
        "_attached_policies": ["AmazonEC2ReadOnlyAccess"],
        "_last_key_used": _days_ago(10).isoformat(),
        "_has_console_access": True,
        "_mfa": True,
    },
    {
        "UserId": "aws-002",
        "UserName": "bob.devops",
        "accountEnabled": True,
        "_groups": ["Administrators", "DevOps", "NetworkAdmins"],  # RIESGO: múltiples grupos admin
        "_attached_policies": [
            "AdministratorAccess",
            "AmazonS3FullAccess",
            "AmazonEC2FullAccess",
            "IAMFullAccess",
            "AWSLambdaFullAccess",
        ],
        "_last_key_used": _days_ago(3).isoformat(),
        "_has_console_access": True,
        "_mfa": False,  # RIESGO: admin sin MFA
    },
    {
        "UserId": "aws-003",
        "UserName": "ci.service.account",
        "accountEnabled": True,
        "_groups": ["CI-CD"],
        "_attached_policies": ["AmazonS3ReadOnlyAccess", "CloudWatchReadOnlyAccess"],
        "_last_key_used": _days_ago(1).isoformat(),
        "_has_console_access": False,
        "_mfa": False,  # Service accounts no tienen MFA — esperado
    },
    {
        "UserId": "aws-004",
        "UserName": "old.contractor",
        "accountEnabled": True,
        "_groups": ["Developers", "DataScience"],
        "_attached_policies": ["AmazonS3FullAccess", "AthenaFullAccess"],
        "_last_key_used": _days_ago(150).isoformat(),  # INACTIVO
        "_has_console_access": True,
        "_mfa": False,
    },
]

MOCK_GOOGLE_USERS: list[dict[str, Any]] = [
    {
        "id": "google-001",
        "primaryEmail": "ana.martinez@empresa.com",
        "name": {"fullName": "Ana Martinez"},
        "suspended": False,
        "isEnrolledIn2Sv": True,
        "orgUnitPath": "/Engineering",
        "lastLoginTime": _days_ago(3).isoformat() + "Z",
        "_roles": [],
    },
    {
        "id": "google-002",
        "primaryEmail": "superadmin@empresa.com",
        "name": {"fullName": "Super Admin"},
        "suspended": False,
        "isEnrolledIn2Sv": False,  # RIESGO: admin sin MFA
        "orgUnitPath": "/IT",
        "lastLoginTime": _days_ago(1).isoformat() + "Z",
        "_roles": ["_SEED_ADMIN_ROLE", "SUPER_ADMIN"],
    },
    {
        "id": "google-003",
        "primaryEmail": "inactive.user@empresa.com",
        "name": {"fullName": "Inactive User"},
        "suspended": False,
        "isEnrolledIn2Sv": True,
        "orgUnitPath": "/Operations",
        "lastLoginTime": "1970-01-01T00:00:00.000Z",  # Nunca hizo login
        "_roles": [],
    },
    {
        "id": "google-004",
        "primaryEmail": "suspended.admin@empresa.com",
        "name": {"fullName": "Suspended Admin"},
        "suspended": True,  # DESHABILITADA
        "isEnrolledIn2Sv": False,
        "orgUnitPath": "/IT",
        "lastLoginTime": _days_ago(300).isoformat() + "Z",
        "_roles": ["_SEED_ADMIN_ROLE"],  # RIESGO: suspendida con rol admin
    },
]


class MockCollector(BaseCollector):
    """
    Collector que retorna datos ficticios pero realistas.
    Diseñado para:
    - Desarrollo sin credenciales cloud
    - Testing del pipeline completo
    - Demostraciones del sistema

    Incluye usuarios con diferentes perfiles de riesgo para validar
    que el Risk Engine los clasifica correctamente.
    """

    def __init__(self, provider: ProviderType, **kwargs) -> None:
        super().__init__(**kwargs)
        self._provider = provider

    @property
    def provider_type(self) -> ProviderType:
        return self._provider

    async def _fetch_users(self) -> list[dict[str, Any]]:
        """Retorna datos mock según el proveedor configurado."""
        dataset_map = {
            ProviderType.AZURE: MOCK_AZURE_USERS,
            ProviderType.AWS: MOCK_AWS_USERS,
            ProviderType.GOOGLE: MOCK_GOOGLE_USERS,
        }
        dataset = dataset_map.get(self._provider, [])
        logger.info("MockCollector [%s] — retornando %d usuarios mock", self._provider.value, len(dataset))
        return dataset

    def _normalize_batch(self, raw_users: list[dict[str, Any]]) -> list[NormalizedUser]:
        """Normaliza datos mock al schema NormalizedUser."""
        normalizer_map = {
            ProviderType.AZURE: self._normalize_azure,
            ProviderType.AWS: self._normalize_aws,
            ProviderType.GOOGLE: self._normalize_google,
        }
        normalize_fn = normalizer_map.get(self._provider, lambda x: [])
        return [normalize_fn(raw) for raw in raw_users]

    def _normalize_azure(self, raw: dict) -> NormalizedUser:
        last_login = None
        sign_in = raw.get("signInActivity", {})
        if sign_in and sign_in.get("lastSignInDateTime"):
            try:
                last_login = datetime.fromisoformat(
                    sign_in["lastSignInDateTime"].replace("Z", "+00:00")
                )
            except ValueError:
                pass

        return NormalizedUser(
            user_id=raw["id"],
            email=raw.get("mail", ""),
            display_name=raw.get("displayName", ""),
            provider=ProviderType.AZURE,
            roles=raw.get("_directory_roles", []),
            permissions=[],
            account_status=AccountStatus.ACTIVE if raw.get("accountEnabled") else AccountStatus.DISABLED,
            mfa_enabled=raw.get("_mfa", False),
            last_login=last_login,
            department=raw.get("department"),
            collected_at=_NOW,
            raw=raw,
        )

    def _normalize_aws(self, raw: dict) -> NormalizedUser:
        last_login = None
        if raw.get("_last_key_used"):
            try:
                last_login = datetime.fromisoformat(raw["_last_key_used"])
            except ValueError:
                pass

        return NormalizedUser(
            user_id=raw["UserId"],
            email=raw["UserName"],
            display_name=raw["UserName"],
            provider=ProviderType.AWS,
            roles=raw.get("_groups", []),
            permissions=raw.get("_attached_policies", []),
            account_status=AccountStatus.ACTIVE,
            mfa_enabled=raw.get("_mfa", False),
            last_login=last_login,
            collected_at=_NOW,
            raw=raw,
        )

    def _normalize_google(self, raw: dict) -> NormalizedUser:
        last_login = None
        login_time = raw.get("lastLoginTime", "")
        if login_time and login_time != "1970-01-01T00:00:00.000Z":
            try:
                last_login = datetime.fromisoformat(login_time.replace("Z", "+00:00"))
            except ValueError:
                pass

        return NormalizedUser(
            user_id=raw["id"],
            email=raw.get("primaryEmail", ""),
            display_name=raw.get("name", {}).get("fullName", ""),
            provider=ProviderType.GOOGLE,
            roles=raw.get("_roles", []),
            permissions=[],
            account_status=AccountStatus.DISABLED if raw.get("suspended") else AccountStatus.ACTIVE,
            mfa_enabled=raw.get("isEnrolledIn2Sv", False),
            last_login=last_login,
            department=raw.get("orgUnitPath"),
            collected_at=_NOW,
            raw=raw,
        )
