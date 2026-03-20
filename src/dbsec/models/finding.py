# src/dbsec/models/finding.py

from pydantic import BaseModel, Field, field_validator

from .enums import Category, Severity, Status


class Finding(BaseModel):
    """
    Resultado de un check de seguridad individual.

    Producido por los scanners y consumido por la TUI, reporters y AIAdvisor.
    Los scanners NUNCA lanzan excepciones: un error de permisos o de query
    se representa como Finding(status=SKIP).

    Invariantes:
        - Si status es FAIL o WARN, recommendation y raw_evidence deben ser
          no vacíos (advertidos en validación).
        - check tiene un máximo de 60 caracteres (límite de columna en TUI).
        - scanner contiene solo el identificador corto, ej: "ssl", "privs".
    """

    scanner:        str      = Field(..., description="Identificador del scanner, ej: 'ssl'")
    category:       Category
    check:          str      = Field(..., max_length=60, description="Texto corto para la TUI")
    status:         Status
    severity:       Severity
    detail:         str      = Field(..., description="Mensaje técnico con valores encontrados")
    recommendation: str      = Field(default="", description="Acción correctiva. Vacío si PASS/SKIP.")
    raw_evidence:   dict     = Field(default_factory=dict, description="Datos crudos para DetailScreen")

    # ── Validadores ─────────────────────────────────────────────────────────

    @field_validator("scanner")
    @classmethod
    def scanner_must_be_lowercase(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("El campo 'scanner' no puede estar vacío.")
        return v.strip().lower()

    @field_validator("check")
    @classmethod
    def check_must_not_be_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("El campo 'check' no puede estar vacío.")
        return v.strip()

    @field_validator("detail")
    @classmethod
    def detail_must_not_be_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("El campo 'detail' no puede estar vacío.")
        return v.strip()

    # ── Helpers ──────────────────────────────────────────────────────────────

    @property
    def is_actionable(self) -> bool:
        """True si el finding requiere acción (FAIL o WARN)."""
        return self.status in (Status.FAIL, Status.WARN)

    @property
    def passed(self) -> bool:
        """True si el check pasó correctamente."""
        return self.status == Status.PASS

    @property
    def skipped(self) -> bool:
        """True si el check fue omitido (sin permisos o motor no soportado)."""
        return self.status == Status.SKIP

    def severity_css_class(self) -> str:
        """Retorna la clase CSS de severidad para uso en widgets Textual."""
        return f"severity-{self.severity.value.lower()}"

    def __str__(self) -> str:
        return (
            f"[{self.status.value}] {self.check} "
            f"({self.severity.value}) — {self.scanner}"
        )
