"""
Risk Engine — calcula el risk_score final por usuario.
Consolida los findings del BaselineComparator y AnomalyDetector,
aplica pesos y multiplicadores, y produce el UserRiskResult.
"""
import logging

from app.analyzers.anomaly_detector import AnomalyAnalysis, AnomalyDetector
from app.analyzers.baseline_comparator import BaselineAnalysis, BaselineComparator
from app.models.risk import Finding, RiskLevel, UserRiskResult
from app.models.user import AccountStatus, NormalizedUser
from app.normalizers.base import NormalizationResult
from app.risk.rules import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS, RiskThresholds, score_to_level

logger = logging.getLogger(__name__)


class RiskEngine:
    """
    Motor central de scoring de riesgo.

    Flujo por usuario:
    1. Recibe NormalizationResult (usuario enriquecido)
    2. Ejecuta BaselineComparator → findings de permisos
    3. Ejecuta AnomalyDetector → findings de comportamiento
    4. Consolida todos los findings
    5. Calcula score sumando contribuciones + aplica multiplicadores
    6. Clasifica en LOW / MEDIUM / HIGH
    7. Genera recomendaciones consolidadas
    8. Retorna UserRiskResult
    """

    def __init__(
        self,
        thresholds: RiskThresholds = DEFAULT_THRESHOLDS,
        inactivity_threshold_days: int = 90,
    ) -> None:
        self._thresholds = thresholds
        self._baseline_comparator = BaselineComparator()
        self._anomaly_detector = AnomalyDetector(
            inactivity_threshold_days=inactivity_threshold_days
        )

    def evaluate(self, norm_result: NormalizationResult) -> UserRiskResult:
        """
        Evalúa el riesgo de un usuario.

        Args:
            norm_result: Resultado del Normalizer Layer

        Returns:
            UserRiskResult con score, nivel, findings y recomendaciones
        """
        user = norm_result.user

        # 1. Análisis de baseline
        baseline: BaselineAnalysis = self._baseline_comparator.analyze(norm_result)

        # 2. Análisis de anomalías
        anomaly: AnomalyAnalysis = self._anomaly_detector.analyze(
            user, is_service_account=norm_result.is_service_account
        )

        # 3. Consolidar todos los findings
        all_findings: list[Finding] = baseline.findings + anomaly.findings

        # 4. Calcular score base sumando contribuciones
        base_score = sum(f.score_contribution for f in all_findings)

        # 5. Aplicar multiplicadores
        final_score = self._apply_multipliers(base_score, user, all_findings)

        # 6. Limitar a 100
        final_score = min(final_score, 100)

        # 7. Determinar nivel de riesgo
        risk_level = score_to_level(final_score, self._thresholds)

        # 8. Generar recomendaciones priorizadas
        recommendations = self._build_recommendations(all_findings, risk_level)

        result = UserRiskResult(
            user=user,
            risk_score=final_score,
            risk_level=risk_level,
            findings=all_findings,
            recommendations=recommendations,
        )

        logger.info(
            "RiskEngine [%s] %s — score=%d level=%s findings=%d",
            user.provider.value,
            user.email,
            final_score,
            risk_level.value,
            len(all_findings),
        )

        return result

    def evaluate_batch(self, norm_results: list[NormalizationResult]) -> list[UserRiskResult]:
        """Evalúa el riesgo de una lista de usuarios."""
        results = []
        for nr in norm_results:
            try:
                result = self.evaluate(nr)
                results.append(result)
            except Exception as exc:
                logger.error(
                    "RiskEngine — error evaluando %s: %s",
                    nr.user.email, str(exc),
                )
        return results

    # ------------------------------------------------------------------
    # Lógica interna de scoring
    # ------------------------------------------------------------------

    def _apply_multipliers(
        self,
        base_score: int,
        user: NormalizedUser,
        findings: list[Finding],
    ) -> int:
        """
        Aplica multiplicadores de riesgo al score base.
        Los multiplicadores aumentan el score en situaciones de riesgo compuesto.
        """
        score = float(base_score)

        # Multiplicador por rol admin — los admins tienen mayor impacto
        if user.has_admin_role():
            score *= DEFAULT_WEIGHTS.admin_role_multiplier
            logger.debug(
                "%s — multiplicador admin aplicado: %.0f → %.0f",
                user.email, base_score, score,
            )

        # Multiplicador por cuenta deshabilitada con permisos
        if (user.account_status == AccountStatus.DISABLED
                and (user.roles or user.permissions)):
            score *= DEFAULT_WEIGHTS.disabled_account_multiplier
            logger.debug(
                "%s — multiplicador cuenta deshabilitada aplicado: %.0f",
                user.email, score,
            )

        return int(score)

    def _build_recommendations(
        self, findings: list[Finding], risk_level: RiskLevel
    ) -> list[str]:
        """
        Construye lista de recomendaciones priorizando por severidad.
        Las recomendaciones HIGH van primero.
        """
        # Ordenar findings: HIGH primero, luego MEDIUM, luego LOW
        severity_order = {RiskLevel.HIGH: 0, RiskLevel.MEDIUM: 1, RiskLevel.LOW: 2}
        sorted_findings = sorted(
            findings,
            key=lambda f: severity_order.get(f.severity, 99),
        )

        # Deduplicar recomendaciones manteniendo orden
        seen: set[str] = set()
        recommendations: list[str] = []
        for finding in sorted_findings:
            rec = finding.recommendation
            if rec not in seen:
                seen.add(rec)
                recommendations.append(rec)

        # Añadir recomendación de escalada para HIGH
        if risk_level == RiskLevel.HIGH and recommendations:
            recommendations.insert(
                0,
                "ACCIÓN INMEDIATA REQUERIDA — Escalar al equipo de seguridad para revisión urgente."
            )

        return recommendations
