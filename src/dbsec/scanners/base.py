# src/dbsec/scanners/base.py

from abc import ABC, abstractmethod
from typing import Callable

from ..connectors.base import AbstractConnector
from ..models.finding import Finding
from ..models.enums import Category, Severity, Status


class AbstractScanner(ABC):
    """
    Contrato base para todos los scanners de seguridad de DBSec.

    Reglas:
    - scan() NUNCA lanza excepciones — los errores se convierten en Finding(SKIP).
    - scan() NUNCA importa ni usa Textual.
    - Solo queries SELECT / SHOW — nunca DML ni DDL.
    - raw_evidence no vacío para findings FAIL/WARN.
    - recommendation no vacío para findings FAIL/WARN.
    """

    NAME:              str = ""
    DISPLAY_NAME:      str = ""
    DESCRIPTION:       str = ""
    SUPPORTED_ENGINES: tuple[str, ...] = ("postgresql", "mysql")

    def __init__(
        self,
        connector: AbstractConnector,
        progress_callback: Callable[[str, int], None] | None = None,
    ) -> None:
        self.connector         = connector
        self._progress_callback = progress_callback
        self._engine           = connector.get_engine_type()

    # ── API pública ───────────────────────────────────────────────────────────

    @abstractmethod
    def scan(self) -> list[Finding]:
        """
        Ejecuta todos los checks del scanner.

        Returns:
            Lista de Finding. Nunca lanza excepciones.
            Lista vacía si no hay checks aplicables al motor.
        """

    def is_supported(self) -> bool:
        """True si el motor actual está en SUPPORTED_ENGINES."""
        return self._engine in self.SUPPORTED_ENGINES

    # ── Helpers para subclases ────────────────────────────────────────────────

    def _skip(self, check: str, reason: str) -> Finding:
        """
        Crea un Finding SKIP estandarizado para cuando un check no puede ejecutarse.

        Args:
            check:  Nombre corto del check (≤ 60 chars).
            reason: Motivo del skip — sin permisos, motor no soportado, error de query.
        """
        return Finding(
            scanner=self.NAME,
            category=self._default_category(),
            check=check[:60],
            status=Status.SKIP,
            severity=Severity.INFO,
            detail=f"Check omitido: {reason}",
            recommendation="",
            raw_evidence={},
        )

    def _default_category(self) -> Category:
        """Categoría por defecto del scanner. Subclases pueden sobreescribir."""
        return Category.CONFIG

    def _report_progress(self, pct: int) -> None:
        """
        Llama al callback de progreso si está disponible.

        Args:
            pct: Porcentaje de completitud (0-100).
        """
        if self._progress_callback is not None:
            try:
                self._progress_callback(self.DISPLAY_NAME, pct)
            except Exception:
                pass  # El callback nunca debe romper el scanner
