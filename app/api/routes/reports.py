"""GET /report/{id} — recupera un reporte previo por su ID."""
import logging

from fastapi import APIRouter, HTTPException, status

from app.reports.generator import ReportGenerator

logger = logging.getLogger(__name__)
router = APIRouter()

_report_generator = ReportGenerator()


@router.get("/report/{report_id}", tags=["Reports"])
async def get_report(report_id: str) -> dict:
    """
    Recupera un reporte de Access Review por su ID.

    El report_id se obtiene de la respuesta de POST /review/run.
    El reporte incluye: executive summary, detalle por usuario,
    findings, risk scores y recomendaciones.
    """
    # Validar formato UUID básico para evitar path traversal
    import re
    if not re.match(r"^[0-9a-f\-]{36}$", report_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Formato de report_id inválido.",
        )

    report = _report_generator.get_report(report_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Reporte '{report_id}' no encontrado.",
        )

    logger.info("Reporte consultado — report_id=%s", report_id)
    return report


@router.get("/reports", tags=["Reports"])
async def list_reports() -> dict:
    """Lista los IDs de todos los reportes disponibles."""
    report_ids = _report_generator.list_reports()
    return {"total": len(report_ids), "report_ids": report_ids}
