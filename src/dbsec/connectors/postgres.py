# src/dbsec/connectors/postgres.py

from typing import Any
from urllib.parse import unquote, urlparse

import psycopg2
import psycopg2.extras

from .base import AbstractConnector


class PostgreSQLConnector(AbstractConnector):
    """
    Conector para PostgreSQL usando psycopg2.

    DSN format: postgresql://user:pass@host:port/dbname
                postgres://user:pass@host:port/dbname   (alias)

    Permisos mínimos recomendados para auditoría:
        GRANT pg_monitor TO <auditor>;
        GRANT SELECT ON pg_catalog.pg_roles TO <auditor>;
        GRANT SELECT ON pg_catalog.pg_hba_file_rules TO <auditor>;  -- PG 10+
        GRANT SELECT ON pg_catalog.pg_settings TO <auditor>;

    SSL:
        Pasar sslmode como query param en el DSN:
        postgresql://user:pass@host/db?sslmode=require
        Valores: disable | allow | prefer | require | verify-ca | verify-full
    """

    ENGINE_TYPE  = "postgresql"
    DEFAULT_PORT = 5432

    def __init__(self, dsn: str, timeout: int = 10) -> None:
        self._dsn     = dsn
        self._timeout = timeout
        self._conn: psycopg2.extensions.connection | None = None
        self._params  = self._parse_dsn(dsn)

    # ── Conexión ────────────────────────────────────────────────────────────

    def connect(self) -> None:
        """
        Establece la conexión a PostgreSQL.

        Raises:
            ConnectionError: Envuelve cualquier excepción de psycopg2.
        """
        try:
            self._conn = psycopg2.connect(
                host             = self._params["host"],
                port             = self._params["port"],
                user             = self._params["user"],
                password         = self._params["password"],
                dbname           = self._params["database"],
                connect_timeout  = self._timeout,
                **self._params.get("ssl_kwargs", {}),
            )
            # Modo autocommit: solo hacemos SELECT, no necesitamos transacciones.
            self._conn.autocommit = True
        except psycopg2.OperationalError as e:
            raise ConnectionError(
                f"No se pudo conectar a PostgreSQL en "
                f"{self._params['host']}:{self._params['port']} — {e}"
            ) from e
        except psycopg2.Error as e:
            raise ConnectionError(
                f"Error de PostgreSQL al conectar ({self._mask_dsn()}) — {e}"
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
        return self._conn is not None and self._conn.closed == 0

    # ── Ejecución de queries ────────────────────────────────────────────────

    def execute(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        """
        Ejecuta query y retorna todas las filas como lista de dicts.

        Usa RealDictCursor para que las columnas sean las keys directamente.

        Raises:
            RuntimeError: Si el conector no está conectado o la query falla.
        """
        self._assert_connected()
        try:
            with self._conn.cursor(
                cursor_factory=psycopg2.extras.RealDictCursor
            ) as cursor:
                cursor.execute(query, params)
                rows = cursor.fetchall() or []
                return [dict(row) for row in rows]
        except psycopg2.Error as e:
            raise RuntimeError(
                f"Query falló en PostgreSQL: {query[:100]}... — {e}"
            ) from e

    def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        """Retorna la primera fila o None si no hay resultados."""
        rows = self.execute(query, params)
        return rows[0] if rows else None

    # ── Metadata del servidor ───────────────────────────────────────────────

    def get_server_version(self) -> str:
        """
        Retorna la versión de PostgreSQL.

        Ejemplo de retorno: "15.3"
        """
        try:
            row = self.fetch_one("SELECT current_setting('server_version') AS version")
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
            ?sslmode=require
            ?sslmode=verify-full&sslrootcert=/path/to/ca.crt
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
        ssl_kwargs: dict[str, str] = {}
        if parsed.query:
            from urllib.parse import parse_qs
            qs = parse_qs(parsed.query)
            ssl_map = {
                "sslmode":     "sslmode",
                "sslcert":     "sslcert",
                "sslkey":      "sslkey",
                "sslrootcert": "sslrootcert",
            }
            for qs_key, pg_key in ssl_map.items():
                if qs_key in qs:
                    ssl_kwargs[pg_key] = qs[qs_key][0]

        params["ssl_kwargs"] = ssl_kwargs
        return params

    # ── Helpers internos ────────────────────────────────────────────────────

    def _assert_connected(self) -> None:
        if not self.is_connected:
            raise RuntimeError(
                "PostgreSQLConnector no está conectado. Llamar connect() primero."
            )

    def _mask_dsn(self) -> str:
        """Retorna el DSN con la contraseña oculta para logs."""
        p = self._params
        return (
            f"{self.ENGINE_TYPE}://{p['user']}:***"
            f"@{p['host']}:{p['port']}/{p['database']}"
        )
