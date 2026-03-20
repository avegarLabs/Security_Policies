# src/dbsec/reporters/base.py

from abc import ABC, abstractmethod
from pathlib import Path

from ..models.report import AuditReport


class AbstractReporter(ABC):
    """
    Contrato base para exportadores de reportes de auditoría.

    Reglas:
    - write() lanza IOError si falla la escritura del archivo.
    - to_string() retorna el contenido como string (sin escribir a disco).
    - No importa nada de dbsec.tui ni de dbsec.cli.
    """

    @abstractmethod
    def to_string(self, report: AuditReport) -> str:
        """
        Serializa el reporte a string en el formato del reporter.

        Args:
            report: AuditReport a serializar.

        Returns:
            Contenido del reporte como string.
        """

    def write(self, report: AuditReport, path: Path) -> None:
        """
        Escribe el reporte serializado en el archivo indicado.

        Args:
            report: AuditReport a serializar.
            path:   Ruta de destino (se crea si no existe).

        Raises:
            IOError: Si la escritura falla.
        """
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            content = self.to_string(report)
            encoding = self._encoding()
            path.write_text(content, encoding=encoding)
        except OSError as e:
            raise IOError(f"No se pudo escribir el reporte en {path}: {e}") from e

    def _encoding(self) -> str:
        """Encoding a usar al escribir el archivo. Subclases pueden sobreescribir."""
        return "utf-8"
