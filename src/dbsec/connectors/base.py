# src/dbsec/connectors/base.py

from abc import ABC, abstractmethod
from typing import Any


class AbstractConnector(ABC):
    """
    Contrato base que todo conector de motor de base de datos debe implementar.

    Reglas:
    - connect() lanza ConnectionError (nunca excepciones del driver directamente).
    - execute() siempre retorna list[dict] (nunca tuples ni None).
    - fetch_one() retorna dict | None.
    - disconnect() es idempotente — seguro llamar múltiples veces.
    - _mask_dsn() oculta la contraseña en cualquier salida de log.
    """

    # ── Conexión ────────────────────────────────────────────────────────────

    @abstractmethod
    def connect(self) -> None:
        """
        Establece la conexión al motor.

        Raises:
            ConnectionError: Si la conexión falla por cualquier motivo.
        """

    @abstractmethod
    def disconnect(self) -> None:
        """Cierra la conexión de forma limpia. Nunca lanza excepciones."""

    @property
    @abstractmethod
    def is_connected(self) -> bool:
        """True si hay una conexión activa al motor."""

    # ── Ejecución de queries ────────────────────────────────────────────────

    @abstractmethod
    def execute(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        """
        Ejecuta una query y retorna todas las filas como lista de dicts.

        Args:
            query:  SQL a ejecutar. Solo SELECT / SHOW — nunca DML/DDL.
            params: Parámetros parametrizados para prevenir SQL injection.

        Returns:
            Lista de dicts donde las keys son los nombres de columna.
            Lista vacía si no hay resultados.

        Raises:
            RuntimeError: Si la query falla o el conector no está conectado.
        """

    @abstractmethod
    def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        """
        Ejecuta una query y retorna la primera fila, o None si no hay resultados.

        Args:
            query:  SQL a ejecutar.
            params: Parámetros parametrizados.

        Returns:
            Dict con la primera fila, o None.
        """

    # ── Metadata del servidor ───────────────────────────────────────────────

    @abstractmethod
    def get_server_version(self) -> str:
        """
        Retorna la versión del servidor como string legible.

        Returns:
            Ejemplo: "15.3", "8.0.33", "unknown" si no se puede obtener.
        """

    @abstractmethod
    def get_engine_type(self) -> str:
        """
        Retorna el identificador del motor en minúsculas.

        Returns:
            Ejemplo: "postgresql", "mysql".
        """

    # ── Helpers internos ────────────────────────────────────────────────────

    @abstractmethod
    def _mask_dsn(self) -> str:
        """
        Retorna el DSN con la contraseña reemplazada por '***'.
        Usar en logs y mensajes de error — nunca loguear el DSN original.
        """

    @abstractmethod
    def _parse_dsn(self, dsn: str) -> dict[str, Any]:
        """
        Parsea el DSN en sus componentes de conexión.

        Returns:
            Dict con keys: host, port, user, password, database.
        """
