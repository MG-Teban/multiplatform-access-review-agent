"""
Collector para Google Workspace via Admin SDK.
Recopila usuarios, roles y último login.
Autenticación: Service Account con Domain-Wide Delegation.
"""
import asyncio
import logging
from datetime import datetime
from typing import Any, Optional

from app.collectors.base import APICollectorError, AuthCollectorError, BaseCollector
from app.models.user import AccountStatus, NormalizedUser, ProviderType

logger = logging.getLogger(__name__)

ADMIN_SDK_SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
]


class GoogleCollector(BaseCollector):
    """
    Recopila identidades desde Google Workspace.
    Obtiene: usuarios, roles asignados y último login.
    Usa Domain-Wide Delegation para actuar como admin del dominio.
    """

    def __init__(
        self,
        service_account_file: str,
        admin_email: str,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._service_account_file = service_account_file
        self._admin_email = admin_email
        self._service = None

    @property
    def provider_type(self) -> ProviderType:
        return ProviderType.GOOGLE

    def _build_service(self):
        """Inicializa el cliente Admin SDK con delegación."""
        if self._service:
            return self._service
        try:
            from google.oauth2 import service_account
            from googleapiclient.discovery import build

            credentials = service_account.Credentials.from_service_account_file(
                self._service_account_file,
                scopes=ADMIN_SDK_SCOPES,
            ).with_subject(self._admin_email)

            self._service = build("admin", "directory_v1", credentials=credentials, cache_discovery=False)
            return self._service
        except FileNotFoundError:
            raise AuthCollectorError("google", f"Archivo service account no encontrado: {self._service_account_file}")
        except Exception as exc:
            raise AuthCollectorError("google", f"Error inicializando Admin SDK: {str(exc)}")

    async def _fetch_users(self) -> list[dict[str, Any]]:
        """Obtiene todos los usuarios del dominio con paginación."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self._fetch_users_sync)

    def _fetch_users_sync(self) -> list[dict[str, Any]]:
        """Lógica síncrona de recopilación Google Workspace."""
        try:
            service = self._build_service()
            all_users = []
            page_token = None

            while True:
                request = service.users().list(
                    customer="my_customer",
                    maxResults=100,
                    pageToken=page_token,
                    projection="full",
                    orderBy="email",
                )
                result = request.execute()
                users = result.get("users", [])
                all_users.extend(users)
                page_token = result.get("nextPageToken")
                if not page_token:
                    break

            # Enriquecer con roles asignados
            for user in all_users:
                user["_roles"] = self._get_user_roles(service, user["id"])

            logger.info("Google — %d usuarios obtenidos de Workspace", len(all_users))
            return all_users

        except AuthCollectorError:
            raise
        except Exception as exc:
            raise APICollectorError("google", f"Error Admin SDK: {str(exc)}")

    def _get_user_roles(self, service, user_id: str) -> list[str]:
        """Obtiene los roles asignados a un usuario en Google Workspace."""
        try:
            result = service.roleAssignments().list(
                customer="my_customer",
                userKey=user_id,
            ).execute()
            return [r.get("roleId", "") for r in result.get("items", [])]
        except Exception:
            return []

    def _normalize_batch(self, raw_users: list[dict[str, Any]]) -> list[NormalizedUser]:
        """Convierte usuarios de Google Workspace al schema NormalizedUser."""
        normalized = []
        for raw in raw_users:
            try:
                normalized.append(self._normalize_one(raw))
            except Exception as exc:
                logger.warning("Google — error normalizando usuario %s: %s", raw.get("primaryEmail"), str(exc))
        return normalized

    def _normalize_one(self, raw: dict[str, Any]) -> NormalizedUser:
        """Normaliza un usuario individual de Google Workspace."""
        # Último login
        last_login: Optional[datetime] = None
        if raw.get("lastLoginTime") and raw["lastLoginTime"] != "1970-01-01T00:00:00.000Z":
            try:
                last_login = datetime.fromisoformat(raw["lastLoginTime"].replace("Z", "+00:00"))
            except ValueError:
                pass

        # Estado de la cuenta
        status = AccountStatus.DISABLED if raw.get("suspended") else AccountStatus.ACTIVE

        # MFA — Google lo llama "isEnrolledIn2Sv"
        mfa_enabled = raw.get("isEnrolledIn2Sv", False)

        # Permisos individuales (custom schemas si existen)
        permissions = []
        if raw.get("customSchemas"):
            for schema_values in raw["customSchemas"].values():
                if isinstance(schema_values, dict):
                    permissions.extend(str(v) for v in schema_values.values() if v)

        return NormalizedUser(
            user_id=raw["id"],
            email=raw.get("primaryEmail", ""),
            display_name=raw.get("name", {}).get("fullName", raw.get("primaryEmail", "")),
            provider=ProviderType.GOOGLE,
            roles=raw.get("_roles", []),
            permissions=permissions,
            account_status=status,
            mfa_enabled=mfa_enabled,
            last_login=last_login,
            department=raw.get("orgUnitPath"),
            collected_at=datetime.utcnow(),
            raw=raw,
        )
