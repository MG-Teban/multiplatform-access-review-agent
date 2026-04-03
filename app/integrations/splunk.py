"""Integración con Splunk HEC — reenvía reportes de riesgo HIGH al SIEM."""
import json
import logging

import httpx

from app.utils.config import settings

logger = logging.getLogger(__name__)


class SplunkClient:
    def __init__(self) -> None:
        self._configured = all([settings.splunk_hec_url, settings.splunk_hec_token])
        if not self._configured:
            logger.info("Splunk HEC no configurado — integración deshabilitada")

    async def forward_high_risk_users(self, report_id: str, high_risk_users: list) -> None:
        """Envía usuarios HIGH risk al Splunk HEC para correlación en SIEM."""
        if not self._configured or not high_risk_users:
            return

        events = [
            {
                "time": None,
                "source": "access-review-agent",
                "sourcetype": "iam:access_review",
                "index": "security",
                "event": {
                    "report_id": report_id,
                    **user.to_dict(),
                },
            }
            for user in high_risk_users
        ]

        headers = {
            "Authorization": f"Splunk {settings.splunk_hec_token}",
            "Content-Type": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=10) as client:
                for event in events:
                    response = await client.post(
                        settings.splunk_hec_url,
                        content=json.dumps(event, default=str),
                        headers=headers,
                    )
                    if response.status_code != 200:
                        logger.warning("Splunk HEC respondió %s", response.status_code)

            logger.info("Splunk — %d usuarios HIGH risk enviados", len(events))
        except httpx.HTTPError as exc:
            logger.error("Error enviando a Splunk: %s", str(exc))
