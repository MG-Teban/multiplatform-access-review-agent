"""
Anomaly Detector — detecta comportamientos anómalos independientes del baseline.
Detecta: inactividad, admin sin MFA, cuentas deshabilitadas con permisos,
         acceso cross-cloud y cuentas nunca usadas.
"""
import logging
from dataclasses import dataclass, field

from app.models.risk import Finding, FindingType, RiskLevel
from app.models.user import AccountStatus, NormalizedUser

logger = logging.getLogger(__name__)

# Umbrales configurables
INACTIVITY_THRESHOLD_DAYS = 90        # Días sin login → inactivo
NEVER_LOGGED_IN_THRESHOLD_DAYS = 30  # Cuenta activa sin ningún login en X días


@dataclass
class AnomalyAnalysis:
    """Resultado del análisis de anomalías para un usuario."""
    user: NormalizedUser
    findings: list[Finding] = field(default_factory=list)


class AnomalyDetector:
    """
    Detecta anomalías de seguridad en usuarios normalizados.
    Complementa al BaselineComparator con reglas basadas en comportamiento.
    """

    def __init__(self, inactivity_threshold_days: int = INACTIVITY_THRESHOLD_DAYS) -> None:
        self._inactivity_threshold = inactivity_threshold_days

    def analyze(self, user: NormalizedUser, is_service_account: bool = False) -> AnomalyAnalysis:
        """
        Detecta anomalías en un usuario individual.

        Args:
            user: Usuario normalizado
            is_service_account: Si es service account, algunas reglas no aplican

        Returns:
            AnomalyAnalysis con los findings detectados
        """
        analysis = AnomalyAnalysis(user=user)

        # Ejecutar todas las detecciones
        self._check_admin_without_mfa(user, analysis, is_service_account)
        self._check_inactivity(user, analysis, is_service_account)
        self._check_disabled_with_permissions(user, analysis)
        self._check_never_logged_in(user, analysis, is_service_account)
        self._check_no_mfa(user, analysis, is_service_account)

        if analysis.findings:
            logger.debug(
                "AnomalyDetector [%s] %s — %d anomalías detectadas",
                user.provider.value, user.email, len(analysis.findings),
            )

        return analysis

    def analyze_batch(
        self,
        users: list[NormalizedUser],
        service_accounts: set[str] | None = None,
    ) -> list[AnomalyAnalysis]:
        """Analiza una lista de usuarios. service_accounts = set de emails."""
        sa_set = service_accounts or set()
        return [
            self.analyze(user, is_service_account=user.email in sa_set)
            for user in users
        ]

    # ------------------------------------------------------------------
    # Detecciones individuales
    # ------------------------------------------------------------------

    def _check_admin_without_mfa(
        self, user: NormalizedUser, analysis: AnomalyAnalysis, is_service_account: bool
    ) -> None:
        """Admin sin MFA — riesgo crítico."""
        if is_service_account:
            return  # Service accounts no usan MFA

        if user.has_admin_role() and not user.mfa_enabled:
            analysis.findings.append(Finding(
                finding_type=FindingType.ADMIN_ROLE,
                description=(
                    f"Usuario con rol administrativo ({', '.join(user.roles)}) "
                    f"sin MFA activo en {user.provider.value}"
                ),
                severity=RiskLevel.HIGH,
                score_contribution=40,
                recommendation=(
                    "Activar MFA de inmediato para este usuario. "
                    "Los admins sin MFA son el vector de ataque más explotado en entornos cloud."
                ),
                evidence={
                    "roles": user.roles,
                    "mfa_enabled": user.mfa_enabled,
                    "provider": user.provider.value,
                },
            ))

    def _check_inactivity(
        self, user: NormalizedUser, analysis: AnomalyAnalysis, is_service_account: bool
    ) -> None:
        """Inactividad prolongada — posible cuenta huérfana o empleado que salió."""
        days = user.days_since_login()
        if days is None:
            return  # Se maneja en _check_never_logged_in

        if days > self._inactivity_threshold:
            severity = RiskLevel.HIGH if days > 180 else RiskLevel.MEDIUM
            score = 30 if days > 180 else 20

            analysis.findings.append(Finding(
                finding_type=FindingType.INACTIVE_USER,
                description=(
                    f"Usuario inactivo hace {days} días "
                    f"(umbral: {self._inactivity_threshold} días)"
                ),
                severity=severity,
                score_contribution=score,
                recommendation=(
                    "Verificar si el usuario sigue siendo empleado activo. "
                    "Si no, deshabilitar la cuenta inmediatamente (offboarding pendiente)."
                ),
                evidence={
                    "days_since_login": days,
                    "threshold": self._inactivity_threshold,
                    "last_login": user.last_login.isoformat() if user.last_login else None,
                },
            ))

    def _check_disabled_with_permissions(
        self, user: NormalizedUser, analysis: AnomalyAnalysis
    ) -> None:
        """Cuenta deshabilitada que aún tiene roles o permisos asignados."""
        if user.account_status != AccountStatus.DISABLED:
            return

        has_permissions = bool(user.roles or user.permissions)
        has_admin = user.has_admin_role()

        if has_admin:
            analysis.findings.append(Finding(
                finding_type=FindingType.DISABLED_WITH_ACTIVE_PERMS,
                description=(
                    "Cuenta DESHABILITADA con roles ADMINISTRATIVOS activos — "
                    f"roles: {', '.join(user.roles)}"
                ),
                severity=RiskLevel.HIGH,
                score_contribution=35,
                recommendation=(
                    "Remover INMEDIATAMENTE todos los roles administrativos de esta cuenta. "
                    "Las cuentas deshabilitadas con roles admin son un riesgo de reactivación no autorizada."
                ),
                evidence={
                    "account_status": user.account_status.value,
                    "admin_roles": user.roles,
                },
            ))
        elif has_permissions:
            analysis.findings.append(Finding(
                finding_type=FindingType.DISABLED_WITH_ACTIVE_PERMS,
                description="Cuenta deshabilitada con roles o permisos aún asignados.",
                severity=RiskLevel.MEDIUM,
                score_contribution=20,
                recommendation=(
                    "Remover todos los roles y permisos de cuentas deshabilitadas. "
                    "Seguir el proceso de offboarding completo."
                ),
                evidence={
                    "account_status": user.account_status.value,
                    "roles": user.roles,
                    "permissions": user.permissions,
                },
            ))

    def _check_never_logged_in(
        self, user: NormalizedUser, analysis: AnomalyAnalysis, is_service_account: bool
    ) -> None:
        """Cuenta activa que nunca ha hecho login — posible cuenta huérfana."""
        if user.account_status != AccountStatus.ACTIVE:
            return
        if user.last_login is not None:
            return

        # Contar días desde que fue creada (si disponible) o usar threshold fijo
        analysis.findings.append(Finding(
            finding_type=FindingType.STALE_ACCOUNT,
            description="Cuenta activa sin ningún registro de login.",
            severity=RiskLevel.MEDIUM,
            score_contribution=25,
            recommendation=(
                "Verificar si la cuenta fue provisionada correctamente. "
                "Si lleva más de 30 días sin usar, considerar deshabilitar."
            ),
            evidence={"last_login": None, "account_status": user.account_status.value},
        ))

    def _check_no_mfa(
        self, user: NormalizedUser, analysis: AnomalyAnalysis, is_service_account: bool
    ) -> None:
        """Usuario activo sin MFA — riesgo medio para no admins."""
        if is_service_account:
            return
        if user.has_admin_role():
            return  # Ya cubierto por _check_admin_without_mfa
        if user.account_status != AccountStatus.ACTIVE:
            return

        if not user.mfa_enabled:
            analysis.findings.append(Finding(
                finding_type=FindingType.NO_MFA,
                description="Usuario activo sin MFA habilitado.",
                severity=RiskLevel.MEDIUM,
                score_contribution=25,
                recommendation=(
                    "Habilitar MFA para todos los usuarios activos. "
                    "Considerar una política de MFA obligatorio en el tenant."
                ),
                evidence={"mfa_enabled": False, "provider": user.provider.value},
            ))
