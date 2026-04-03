"""
Baseline Comparator — compara permisos actuales vs baseline esperado.
El baseline define qué roles/permisos son aceptables por proveedor y departamento.
Todo lo que exceda el baseline es un finding.
"""
import logging
from dataclasses import dataclass, field

from app.models.risk import Finding, FindingType, RiskLevel
from app.models.user import NormalizedUser, ProviderType
from app.normalizers.base import NormalizationResult

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------
# Baseline por proveedor — roles permitidos por defecto
# Configurar según la política de la organización
# ----------------------------------------------------------------

AZURE_BASELINE_ROLES: set[str] = {
    "Reader",
    "Contributor",
    "User",
    "Guest",
}

AWS_BASELINE_GROUPS: set[str] = {
    "Developers",
    "ReadOnly",
    "Operations",
    "QA",
    "DataScience",
    "Analytics",
}

AWS_BASELINE_POLICIES: set[str] = {
    "AmazonS3ReadOnlyAccess",
    "CloudWatchReadOnlyAccess",
    "AmazonEC2ReadOnlyAccess",
    "AWSCodeCommitReadOnly",
}

GOOGLE_BASELINE_ROLES: set[str] = {
    "",          # Sin rol asignado — usuario normal
    "Reader",
}

# Máximo de permisos/políticas directas antes de considerarlo excesivo
MAX_DIRECT_PERMISSIONS = {
    ProviderType.AZURE: 3,
    ProviderType.AWS: 4,
    ProviderType.GOOGLE: 2,
    ProviderType.MOCK: 3,
}


@dataclass
class BaselineAnalysis:
    """Resultado del análisis de baseline para un usuario."""
    user: NormalizedUser
    findings: list[Finding] = field(default_factory=list)
    extra_roles: list[str] = field(default_factory=list)
    extra_permissions: list[str] = field(default_factory=list)


class BaselineComparator:
    """
    Compara los permisos actuales de cada usuario contra el baseline esperado.
    Genera findings por cada desviación detectada.
    """

    def analyze(self, norm_result: NormalizationResult) -> BaselineAnalysis:
        """
        Analiza un usuario contra el baseline de su proveedor.

        Args:
            norm_result: Usuario normalizado y enriquecido

        Returns:
            BaselineAnalysis con los findings de desviación
        """
        user = norm_result.user
        analysis = BaselineAnalysis(user=user)

        # Seleccionar analizador según proveedor
        analyzer_map = {
            ProviderType.AZURE: self._analyze_azure,
            ProviderType.AWS: self._analyze_aws,
            ProviderType.GOOGLE: self._analyze_google,
            ProviderType.MOCK: self._analyze_azure,  # Mock usa lógica de Azure
        }

        analyze_fn = analyzer_map.get(user.provider)
        if analyze_fn:
            analyze_fn(user, analysis)

        # Finding genérico: exceso de permisos directos
        self._check_permission_count(user, analysis)

        if analysis.findings:
            logger.debug(
                "BaselineComparator [%s] %s — %d findings",
                user.provider.value, user.email, len(analysis.findings),
            )

        return analysis

    def analyze_batch(self, norm_results: list[NormalizationResult]) -> list[BaselineAnalysis]:
        """Analiza una lista de usuarios contra el baseline."""
        return [self.analyze(nr) for nr in norm_results]

    # ------------------------------------------------------------------
    # Analizadores por proveedor
    # ------------------------------------------------------------------

    def _analyze_azure(self, user: NormalizedUser, analysis: BaselineAnalysis) -> None:
        """Detecta roles de Azure que exceden el baseline."""
        for role in user.roles:
            if role and role not in AZURE_BASELINE_ROLES:
                analysis.extra_roles.append(role)

        if analysis.extra_roles:
            analysis.findings.append(Finding(
                finding_type=FindingType.BASELINE_VIOLATION,
                description=(
                    f"Usuario tiene roles fuera del baseline: {', '.join(analysis.extra_roles)}"
                ),
                severity=RiskLevel.MEDIUM,
                score_contribution=20,
                recommendation=(
                    "Revisar si los roles adicionales están justificados. "
                    "Remover los que no sean necesarios (Least Privilege)."
                ),
                evidence={"extra_roles": analysis.extra_roles, "baseline": list(AZURE_BASELINE_ROLES)},
            ))

    def _analyze_aws(self, user: NormalizedUser, analysis: BaselineAnalysis) -> None:
        """Detecta grupos y políticas AWS que exceden el baseline."""
        # Grupos fuera del baseline
        for group in user.roles:
            if group not in AWS_BASELINE_GROUPS:
                analysis.extra_roles.append(group)

        # Políticas directas fuera del baseline
        for policy in user.permissions:
            if policy not in AWS_BASELINE_POLICIES:
                analysis.extra_permissions.append(policy)

        if analysis.extra_roles:
            analysis.findings.append(Finding(
                finding_type=FindingType.BASELINE_VIOLATION,
                description=f"Grupos fuera del baseline: {', '.join(analysis.extra_roles)}",
                severity=RiskLevel.MEDIUM,
                score_contribution=15,
                recommendation="Revisar membresía en grupos privilegiados y remover accesos no justificados.",
                evidence={"extra_groups": analysis.extra_roles},
            ))

        if analysis.extra_permissions:
            analysis.findings.append(Finding(
                finding_type=FindingType.EXCESSIVE_PERMISSIONS,
                description=f"Políticas directas no estándar: {', '.join(analysis.extra_permissions)}",
                severity=RiskLevel.MEDIUM,
                score_contribution=20,
                recommendation="Mover permisos a grupos en lugar de adjuntarlos directamente al usuario.",
                evidence={"extra_policies": analysis.extra_permissions},
            ))

    def _analyze_google(self, user: NormalizedUser, analysis: BaselineAnalysis) -> None:
        """Detecta roles de Google Workspace que exceden el baseline."""
        for role in user.roles:
            if role and role not in GOOGLE_BASELINE_ROLES:
                analysis.extra_roles.append(role)

        if analysis.extra_roles:
            analysis.findings.append(Finding(
                finding_type=FindingType.BASELINE_VIOLATION,
                description=f"Roles de admin asignados: {', '.join(analysis.extra_roles)}",
                severity=RiskLevel.HIGH,
                score_contribution=30,
                recommendation=(
                    "Verificar si el rol de admin en Google Workspace está justificado. "
                    "Usar el principio de Least Privilege."
                ),
                evidence={"admin_roles": analysis.extra_roles},
            ))

    def _check_permission_count(self, user: NormalizedUser, analysis: BaselineAnalysis) -> None:
        """Finding genérico por exceso de permisos directos."""
        max_perms = MAX_DIRECT_PERMISSIONS.get(user.provider, 3)
        total = len(user.permissions)

        if total > max_perms:
            analysis.findings.append(Finding(
                finding_type=FindingType.EXCESSIVE_PERMISSIONS,
                description=(
                    f"Exceso de permisos directos: {total} (máximo baseline: {max_perms})"
                ),
                severity=RiskLevel.MEDIUM,
                score_contribution=15,
                recommendation=(
                    f"Reducir permisos directos a un máximo de {max_perms}. "
                    "Consolidar en roles o grupos."
                ),
                evidence={"total_permissions": total, "max_baseline": max_perms},
            ))
