# src/dbsec/models/report.py

from datetime import datetime, timezone

from pydantic import BaseModel, Field, model_validator

from .enums import SEVERITY_SCORE_PENALTY, Severity, Status
from .finding import Finding


class AuditMeta(BaseModel):
    """
    Metadatos de la sesión de auditoría.

    Se construye al inicio del scan y se adjunta al AuditReport.
    dsn_masked nunca debe contener la contraseña en texto plano.
    """

    timestamp:        datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Momento de inicio del scan en UTC.",
    )
    engine:           str = Field(..., description="Nombre del motor: 'PostgreSQL' | 'MySQL'")
    version:          str = Field(..., description="Versión del servidor, ej: '15.3'")
    host:             str = Field(..., description="host:port del servidor auditado")
    database:         str = Field(..., description="Nombre de la base de datos")
    user:             str = Field(..., description="Usuario de conexión")
    dsn_masked:       str = Field(..., description="DSN con contraseña oculta para logs")
    scan_duration_ms: int = Field(default=0, ge=0, description="Duración del scan en milisegundos")


class AuditSummary(BaseModel):
    """
    Resumen cuantitativo de los findings de una auditoría.

    score comienza en 100 y se penaliza según SEVERITY_SCORE_PENALTY.
    El mínimo posible es 0 (nunca negativo).
    """

    critical:   int = Field(default=0, ge=0)
    high:       int = Field(default=0, ge=0)
    medium:     int = Field(default=0, ge=0)
    low:        int = Field(default=0, ge=0)
    info:       int = Field(default=0, ge=0)
    score:      int = Field(default=100, ge=0, le=100)
    pass_count: int = Field(default=0, ge=0)
    skip_count: int = Field(default=0, ge=0)

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> "AuditSummary":
        """
        Construye un AuditSummary calculado a partir de una lista de findings.

        Solo los findings con status FAIL o WARN penalizan el score.
        Los findings PASS y SKIP no penalizan.
        """
        counts: dict[str, int] = {
            "critical": 0, "high": 0, "medium": 0,
            "low": 0, "info": 0, "pass_count": 0, "skip_count": 0,
        }
        penalty = 0

        for f in findings:
            if f.status == Status.PASS:
                counts["pass_count"] += 1
            elif f.status == Status.SKIP:
                counts["skip_count"] += 1
            else:
                # FAIL o WARN: contar por severidad y penalizar score
                key = f.severity.value.lower()
                if key in counts:
                    counts[key] += 1
                penalty += SEVERITY_SCORE_PENALTY.get(f.severity, 0)

        score = max(0, 100 - penalty)
        return cls(score=score, **counts)


class AuditReport(BaseModel):
    """
    Resultado completo de una sesión de auditoría.

    Producido por AuditOrchestrator y consumido por:
    - TUI (FindingsTable, ScoreGauge, AIPanel)
    - Reporters (JSON, HTML)
    - AIAdvisor (para generar recomendaciones)

    El summary se calcula automáticamente al construir el reporte si no
    se proporciona explícitamente (ver model_validator).
    """

    meta:               AuditMeta
    findings:           list[Finding]  = Field(default_factory=list)
    summary:            AuditSummary   = Field(default_factory=AuditSummary)
    ai_recommendations: str            = Field(default="")

    @model_validator(mode="after")
    def _auto_compute_summary(self) -> "AuditReport":
        """
        Si el summary está en su estado por defecto (score=100, todo en 0),
        lo recalcula automáticamente desde los findings.
        Permite construir el reporte sin calcular el summary manualmente.
        """
        default = AuditSummary()
        if self.summary == default and self.findings:
            self.summary = AuditSummary.from_findings(self.findings)
        return self

    # ── Helpers ──────────────────────────────────────────────────────────────

    def compute_summary(self) -> None:
        """Recalcula y reemplaza el summary desde los findings actuales."""
        self.summary = AuditSummary.from_findings(self.findings)

    def findings_by_scanner(self) -> dict[str, list[Finding]]:
        """Agrupa los findings por nombre de scanner."""
        result: dict[str, list[Finding]] = {}
        for f in self.findings:
            result.setdefault(f.scanner, []).append(f)
        return result

    def findings_by_severity(self, sev: Severity) -> list[Finding]:
        """Retorna todos los findings con la severidad indicada."""
        return [f for f in self.findings if f.severity == sev]

    def findings_by_status(self, status: Status) -> list[Finding]:
        """Retorna todos los findings con el status indicado."""
        return [f for f in self.findings if f.status == status]

    def has_critical(self) -> bool:
        """True si existe al menos un finding CRITICAL con status FAIL o WARN."""
        return any(
            f.severity == Severity.CRITICAL and f.is_actionable
            for f in self.findings
        )

    def actionable_findings(self) -> list[Finding]:
        """Retorna solo los findings que requieren acción (FAIL o WARN)."""
        return [f for f in self.findings if f.is_actionable]

    def __str__(self) -> str:
        return (
            f"AuditReport [{self.meta.engine} {self.meta.version}] "
            f"score={self.summary.score}/100 "
            f"findings={len(self.findings)} "
            f"critical={self.summary.critical}"
        )
