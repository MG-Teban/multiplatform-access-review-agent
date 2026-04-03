"""
Collector para AWS IAM via boto3.
Recopila usuarios IAM, grupos, políticas adjuntas y access keys.
Autenticación: Access Key + Secret (producción: STS AssumeRole).
"""
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Optional

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

from app.collectors.base import APICollectorError, AuthCollectorError, BaseCollector
from app.models.user import AccountStatus, NormalizedUser, ProviderType

logger = logging.getLogger(__name__)


class AWSCollector(BaseCollector):
    """
    Recopila identidades desde AWS IAM.
    Obtiene: usuarios, grupos, políticas adjuntas y estado de access keys.
    """

    def __init__(
        self,
        access_key_id: str,
        secret_access_key: str,
        region: str = "us-east-1",
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._region = region
        try:
            session = boto3.Session(
                aws_access_key_id=access_key_id,
                aws_secret_access_key=secret_access_key,
                region_name=region,
            )
            self._iam = session.client("iam")
        except NoCredentialsError as exc:
            raise AuthCollectorError("aws", f"Credenciales AWS inválidas: {str(exc)}")

    @property
    def provider_type(self) -> ProviderType:
        return ProviderType.AWS

    async def _fetch_users(self) -> list[dict[str, Any]]:
        """
        Obtiene usuarios IAM con paginación y enriquece con:
        - Grupos y sus políticas
        - Políticas adjuntas directamente al usuario
        - Último uso de access keys (aproximación al último login)
        """
        # boto3 es síncrono — ejecutar en thread pool para no bloquear el event loop
        loop = asyncio.get_event_loop()
        users = await loop.run_in_executor(None, self._fetch_users_sync)
        return users

    def _fetch_users_sync(self) -> list[dict[str, Any]]:
        """Lógica síncrona de recopilación AWS IAM."""
        try:
            all_users = []
            paginator = self._iam.get_paginator("list_users")

            for page in paginator.paginate():
                for user in page["Users"]:
                    enriched = self._enrich_user(user)
                    all_users.append(enriched)

            logger.info("AWS — %d usuarios IAM obtenidos", len(all_users))
            return all_users

        except ClientError as exc:
            error_code = exc.response["Error"]["Code"]
            if error_code in ("InvalidClientTokenId", "AuthFailure"):
                raise AuthCollectorError("aws", f"Autenticación fallida: {error_code}")
            raise APICollectorError("aws", f"Error AWS IAM: {error_code}")

    def _enrich_user(self, user: dict) -> dict:
        """Enriquece un usuario IAM con grupos, políticas y último acceso."""
        username = user["UserName"]

        # Grupos a los que pertenece
        try:
            groups_resp = self._iam.list_groups_for_user(UserName=username)
            user["_groups"] = [g["GroupName"] for g in groups_resp.get("Groups", [])]
        except ClientError:
            user["_groups"] = []

        # Políticas adjuntas directamente
        try:
            policies_resp = self._iam.list_attached_user_policies(UserName=username)
            user["_attached_policies"] = [
                p["PolicyName"] for p in policies_resp.get("AttachedPolicies", [])
            ]
        except ClientError:
            user["_attached_policies"] = []

        # Último uso de access keys (proxy para último login)
        user["_last_key_used"] = self._get_last_key_used(username)

        # Estado del login profile (si tiene acceso a consola)
        try:
            self._iam.get_login_profile(UserName=username)
            user["_has_console_access"] = True
        except ClientError as exc:
            user["_has_console_access"] = exc.response["Error"]["Code"] != "NoSuchEntity"

        return user

    def _get_last_key_used(self, username: str) -> Optional[str]:
        """Obtiene la fecha del último uso de access keys del usuario."""
        try:
            keys_resp = self._iam.list_access_keys(UserName=username)
            last_used_dates = []

            for key in keys_resp.get("AccessKeyMetadata", []):
                if key["Status"] == "Active":
                    try:
                        key_usage = self._iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                        last_used = key_usage.get("AccessKeyLastUsed", {}).get("LastUsedDate")
                        if last_used:
                            last_used_dates.append(last_used)
                    except ClientError:
                        pass

            if last_used_dates:
                return max(last_used_dates).isoformat()
        except ClientError:
            pass
        return None

    def _normalize_batch(self, raw_users: list[dict[str, Any]]) -> list[NormalizedUser]:
        """Convierte usuarios IAM al schema NormalizedUser."""
        normalized = []
        for raw in raw_users:
            try:
                normalized.append(self._normalize_one(raw))
            except Exception as exc:
                logger.warning("AWS — error normalizando usuario %s: %s", raw.get("UserName"), str(exc))
        return normalized

    def _normalize_one(self, raw: dict[str, Any]) -> NormalizedUser:
        """Normaliza un usuario IAM individual."""
        # Último login aproximado desde access keys
        last_login: Optional[datetime] = None
        if raw.get("_last_key_used"):
            try:
                last_login = datetime.fromisoformat(raw["_last_key_used"].replace("Z", "+00:00"))
            except ValueError:
                pass
        elif raw.get("PasswordLastUsed"):
            try:
                last_login = raw["PasswordLastUsed"].replace(tzinfo=None)
            except Exception:
                pass

        # Roles = grupos en IAM
        roles = raw.get("_groups", [])

        # Permisos = políticas directas + políticas de grupos
        permissions = raw.get("_attached_policies", [])

        return NormalizedUser(
            user_id=raw["UserId"],
            email=raw["UserName"],  # IAM no tiene email — usar username
            display_name=raw["UserName"],
            provider=ProviderType.AWS,
            roles=roles,
            permissions=permissions,
            account_status=AccountStatus.ACTIVE,  # IAM no tiene estado disabled directo
            mfa_enabled=self._check_mfa(raw["UserName"]),
            last_login=last_login,
            collected_at=datetime.utcnow(),
            raw=raw,
        )

    def _check_mfa(self, username: str) -> bool:
        """Verifica si el usuario tiene MFA activo."""
        try:
            mfa_resp = self._iam.list_mfa_devices(UserName=username)
            return len(mfa_resp.get("MFADevices", [])) > 0
        except ClientError:
            return False
