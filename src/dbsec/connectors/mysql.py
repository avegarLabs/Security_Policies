# src/dbsec/connectors/mysql.py

from typing import Any
from urllib.parse import unquote, urlparse

import mysql.connector
import mysql.connector.errors

from .base import AbstractConnector


class MySQLConnector(AbstractConnector):
    """
    Conector para MySQL usando mysql-connector-python.

    DSN format: mysql://user:pass@host:port/dbname

    Permisos mínimos recomendados para auditoría:
        GRANT SELECT ON mysql.user TO '<auditor>'@'%';
        GRANT SELECT ON mysql.db TO '<auditor>'@'%';
        GRANT SELECT ON performance_schema.* TO '<auditor>'@'%';
        GRANT PROCESS ON *.* TO '<auditor>'@'%';
        GRANT SELECT ON information_schema.* TO '<auditor>'@'%';

    SSL:
        Pasar parámetros SSL como query params en el DSN:
        mysql://user:pass@host/db?ssl_ca=/path/ca.crt&ssl_verify_cert=true
        Params soportados: ssl_ca, ssl_cert, ssl_key,
                           ssl_verify_cert, ssl_verify_identity, ssl_disabled
    """

    ENGINE_TYPE  = "mysql"
    DEFAULT_PORT = 3306

    def __init__(self, dsn: str, timeout: int = 10) -> None:
        self._dsn     = dsn
        self._timeout = timeout
        self._conn: mysql.connector.MySQLConnection | None = None
        self._params  = self._parse_dsn(dsn)

    # ── Conexión ────────────────────────────────────────────────────────────

    def connect(self) -> None:
        """
        Establece la conexión a MySQL.

        Raises:
            ConnectionError: Envuelve cualquier excepción de mysql.connector.
        """
        try:
            self._conn = mysql.connector.connect(
                host             = self._params["host"],
                port             = self._params["port"],
                user             = self._params["user"],
                password         = self._params["password"],
                database         = self._params["database"],
                connection_timeout = self._timeout,
                autocommit       = True,
                **self._params.get("ssl_kwargs", {}),
            )
        except mysql.connector.errors.InterfaceError as e:
            raise ConnectionError(
                f"No se pudo conectar a MySQL en "
                f"{self._params['host']}:{self._params['port']} — {e}"
            ) from e
        except mysql.connector.errors.DatabaseError as e:
            raise ConnectionError(
                f"Error de MySQL al conectar ({self._mask_dsn()}) — {e}"
            ) from e
        except mysql.connector.Error as e:
            raise ConnectionError(
                f"Error inesperado de MySQL ({self._mask_dsn()}) — {e}"
            ) from e

    def disconnect(self) -> None:
        """Cierra la conexión. Idempotente — seguro llamar múltiples veces."""
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            finally:
                self._conn = None

    @property
    def is_connected(self) -> bool:
        return self._conn is not None and self._conn.is_connected()

    # ── Ejecución de queries ────────────────────────────────────────────────

    def execute(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        """
        Ejecuta query y retorna todas las filas como lista de dicts.

        Usa dictionary=True en el cursor para obtener dicts directamente.

        Raises:
            RuntimeError: Si el conector no está conectado o la query falla.
        """
        self._assert_connected()
        cursor = self._conn.cursor(dictionary=True)
        try:
            cursor.execute(query, params)
            rows = cursor.fetchall() or []
            return list(rows)
        except mysql.connector.Error as e:
            raise RuntimeError(
                f"Query falló en MySQL: {query[:100]}... — {e}"
            ) from e
        finally:
            cursor.close()

    def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        """Retorna la primera fila o None si no hay resultados."""
        rows = self.execute(query, params)
        return rows[0] if rows else None

    # ── Metadata del servidor ───────────────────────────────────────────────

    def get_server_version(self) -> str:
        """
        Retorna la versión de MySQL.

        Ejemplo de retorno: "8.0.33"
        """
        try:
            row = self.fetch_one("SELECT VERSION() AS version")
            return str(row["version"]) if row else "unknown"
        except Exception:
            return "unknown"

    def get_engine_type(self) -> str:
        return self.ENGINE_TYPE

    # ── DSN Parser ──────────────────────────────────────────────────────────

    def _parse_dsn(self, dsn: str) -> dict[str, Any]:
        """
        Parsea el DSN en componentes de conexión.

        Soporta query params SSL:
            ?ssl_ca=/path/ca.crt
            ?ssl_verify_cert=true&ssl_verify_identity=true
            ?ssl_disabled=true
        """
        parsed = urlparse(dsn)
        params: dict[str, Any] = {
            "host":     parsed.hostname or "localhost",
            "port":     parsed.port or self.DEFAULT_PORT,
            "user":     unquote(parsed.username or ""),
            "password": unquote(parsed.password or ""),
            "database": parsed.path.lstrip("/") or "",
        }

        # Extraer opciones SSL desde query string
        ssl_kwargs: dict[str, Any] = {}
        if parsed.query:
            from urllib.parse import parse_qs
            qs = parse_qs(parsed.query)
            bool_params = {"ssl_verify_cert", "ssl_verify_identity", "ssl_disabled"}
            str_params  = {"ssl_ca", "ssl_cert", "ssl_key"}

            for key in str_params:
                if key in qs:
                    ssl_kwargs[key] = qs[key][0]

            for key in bool_params:
                if key in qs:
                    ssl_kwargs[key] = qs[key][0].lower() in ("true", "1", "yes")

        params["ssl_kwargs"] = ssl_kwargs
        return params

    # ── Helpers internos ────────────────────────────────────────────────────

    def _assert_connected(self) -> None:
        if not self.is_connected:
            raise RuntimeError(
                "MySQLConnector no está conectado. Llamar connect() primero."
            )

    def _mask_dsn(self) -> str:
        """Retorna el DSN con la contraseña oculta para logs."""
        p = self._params
        return (
            f"{self.ENGINE_TYPE}://{p['user']}:***"
            f"@{p['host']}:{p['port']}/{p['database']}"
        )
