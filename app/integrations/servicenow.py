"""Integración con ServiceNow — crea tickets para usuarios HIGH risk."""
import logging

import httpx

from app.utils.config import settings

logger = logging.getLogger(__name__)


class ServiceNowClient:
    def __init__(self) -> None:
        self._configured = all([
            settings.servicenow_instance_url,
            settings.servicenow_username,
            settings.servicenow_password,
        ])
        if not self._configured:
            logger.info("ServiceNow no configurado — integración deshabilitada")

    async def create_ticket_for_high_risk(self, user_result) -> None:
        """Crea un ticket de incidente en ServiceNow para un usuario HIGH risk."""
        if not self._configured:
            return

        user = user_result.user
        description = (
            f"Access Review — Usuario HIGH RISK detectado\n\n"
            f"Usuario: {user.email}\n"
            f"Provider: {user.provider.value}\n"
            f"Risk Score: {user_result.risk_score}/100\n"
            f"Findings: {len(user_result.findings)}\n\n"
            f"Recomendaciones:\n" +
            "\n".join(f"- {r}" for r in user_result.recommendations[:3])
        )

        payload = {
            "short_description": f"[IAM Review] HIGH RISK: {user.email} ({user.provider.value})",
            "description": description,
            "urgency": "2",   # High
            "impact": "2",    # High
            "category": "security",
        }

        url = f"{settings.servicenow_instance_url}/api/now/table/incident"

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                response = await client.post(
                    url,
                    json=payload,
                    auth=(settings.servicenow_username, settings.servicenow_password),
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
            if response.status_code == 201:
                ticket_number = response.json().get("result", {}).get("number", "N/A")
                logger.info("ServiceNow ticket creado: %s para %s", ticket_number, user.email)
            else:
                logger.warning("ServiceNow respondió %s", response.status_code)
        except httpx.HTTPError as exc:
            logger.error("Error creando ticket ServiceNow: %s", str(exc))
