# src/dbsec/reporters/json_reporter.py

import json

from .base import AbstractReporter
from ..models.report import AuditReport


class JSONReporter(AbstractReporter):
    """
    Exporta el AuditReport a JSON estructurado.

    El JSON incluye:
    - meta:               Metadatos de la sesión (motor, versión, host, duración).
    - summary:            Conteos por severidad y score.
    - findings:           Lista completa de findings con todos sus campos.
    - ai_recommendations: Texto de recomendaciones IA (vacío si no disponible).
    """

    def __init__(self, indent: int = 2) -> None:
        self._indent = indent

    def to_string(self, report: AuditReport) -> str:
        """Serializa el reporte a JSON con indentación legible."""
        data = self._build_dict(report)
        return json.dumps(data, indent=self._indent, ensure_ascii=False, default=str)

    # ── Internos ──────────────────────────────────────────────────────────────

    def _build_dict(self, report: AuditReport) -> dict:
        return {
            "meta": {
                "timestamp":        report.meta.timestamp.isoformat(),
                "engine":           report.meta.engine,
                "version":          report.meta.version,
                "host":             report.meta.host,
                "database":         report.meta.database,
                "user":             report.meta.user,
                "dsn_masked":       report.meta.dsn_masked,
                "scan_duration_ms": report.meta.scan_duration_ms,
            },
            "summary": {
                "score":       report.summary.score,
                "critical":    report.summary.critical,
                "high":        report.summary.high,
                "medium":      report.summary.medium,
                "low":         report.summary.low,
                "info":        report.summary.info,
                "pass_count":  report.summary.pass_count,
                "skip_count":  report.summary.skip_count,
            },
            "findings": [
                {
                    "scanner":        f.scanner,
                    "category":       f.category.value,
                    "check":          f.check,
                    "status":         f.status.value,
                    "severity":       f.severity.value,
                    "detail":         f.detail,
                    "recommendation": f.recommendation,
                    "raw_evidence":   f.raw_evidence,
                }
                for f in report.findings
            ],
            "ai_recommendations": report.ai_recommendations,
        }
