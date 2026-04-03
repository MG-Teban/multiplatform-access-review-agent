"""
Collector para Azure Entra ID via Microsoft Graph API.
Recopila usuarios, roles asignados y último login.
Autenticación: OAuth2 Client Credentials Flow.
"""
import logging
from datetime import datetime
from typing import Any, Optional

import httpx

from app.collectors.base import APICollectorError, AuthCollectorError, BaseCollector
from app.models.user import AccountStatus, NormalizedUser, ProviderType

logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"

# Campos que solicitamos a Graph API (solo los necesarios — least privilege)
USER_SELECT_FIELDS = (
    "id,displayName,mail,userPrincipalName,"
    "accountEnabled,signInActivity,"
    "department,jobTitle"
)


class AzureCollector(BaseCollector):
    """
    Recopila identidades desde Azure Entra ID.
    Obtiene: usuarios, roles de directorio asignados y última actividad de login.
    """

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._access_token: Optional[str] = None

    @property
    def provider_type(self) -> ProviderType:
        return ProviderType.AZURE

    async def _get_token(self, client: httpx.AsyncClient) -> str:
        """Obtiene token OAuth2 Client Credentials."""
        token_url = TOKEN_URL.format(tenant_id=self._tenant_id)
        response = await client.post(token_url, data={
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "scope": GRAPH_SCOPE,
        })

        if response.status_code == 401:
            raise AuthCollectorError("azure", "Credenciales inválidas para obtener token.")
        if response.status_code != 200:
            raise APICollectorError("azure", f"Error obteniendo token: {response.status_code}")

        return response.json()["access_token"]

    async def _fetch_users(self) -> list[dict[str, Any]]:
        """
        Obtiene todos los usuarios del tenant via Graph API con paginación.
        Luego enriquece cada usuario con sus roles de directorio.
        """
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            token = await self._get_token(client)
            headers = {"Authorization": f"Bearer {token}"}

            # Recopilar todos los usuarios (con paginación)
            users = []
            url = f"{GRAPH_BASE}/users?$select={USER_SELECT_FIELDS}&$top=100"

            while url:
                response = await client.get(url, headers=headers)
                if response.status_code != 200:
                    raise APICollectorError("azure", f"Error obteniendo usuarios: {response.status_code}")

                data = response.json()
                users.extend(data.get("value", []))
                url = data.get("@odata.nextLink")  # Siguiente página

            # Enriquecer con roles de directorio (una llamada por usuario)
            for user in users:
                try:
                    roles_url = f"{GRAPH_BASE}/users/{user['id']}/memberOf?$select=displayName,roleTemplateId"
                    roles_resp = await client.get(roles_url, headers=headers)
                    if roles_resp.status_code == 200:
                        user["_directory_roles"] = [
                            r.get("displayName", "")
                            for r in roles_resp.json().get("value", [])
                            if r.get("@odata.type") == "#microsoft.graph.directoryRole"
                        ]
                    else:
                        user["_directory_roles"] = []
                except Exception:
                    user["_directory_roles"] = []

            logger.info("Azure — %d usuarios obtenidos de Graph API", len(users))
            return users

    def _normalize_batch(self, raw_users: list[dict[str, Any]]) -> list[NormalizedUser]:
        """Convierte usuarios de Graph API al schema NormalizedUser."""
        normalized = []
        for raw in raw_users:
            try:
                normalized.append(self._normalize_one(raw))
            except Exception as exc:
                logger.warning("Azure — error normalizando usuario %s: %s", raw.get("id"), str(exc))
        return normalized

    def _normalize_one(self, raw: dict[str, Any]) -> NormalizedUser:
        """Normaliza un usuario individual de Graph API."""
        # Extraer último login desde signInActivity
        last_login: Optional[datetime] = None
        sign_in = raw.get("signInActivity", {})
        if sign_in and sign_in.get("lastSignInDateTime"):
            try:
                last_login = datetime.fromisoformat(
                    sign_in["lastSignInDateTime"].replace("Z", "+00:00")
                )
            except ValueError:
                pass

        # Estado de la cuenta
        status = AccountStatus.ACTIVE if raw.get("accountEnabled") else AccountStatus.DISABLED

        # Email — preferir mail sobre userPrincipalName
        email = raw.get("mail") or raw.get("userPrincipalName", "")

        return NormalizedUser(
            user_id=raw["id"],
            email=email,
            display_name=raw.get("displayName", email),
            provider=ProviderType.AZURE,
            roles=raw.get("_directory_roles", []),
            permissions=[],  # Azure usa roles, los permisos son implícitos al rol
            account_status=status,
            mfa_enabled=False,  # Requiere llamada adicional a credentialUserRegistrationDetails
            last_login=last_login,
            department=raw.get("department"),
            collected_at=datetime.utcnow(),
            raw=raw,
        )
