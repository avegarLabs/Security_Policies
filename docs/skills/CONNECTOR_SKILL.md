---
name: connector
description: >
  Usar cuando se necesita implementar soporte para un nuevo motor de base de datos
  en DBSec CLI. Aplica para: agregar soporte a SQLite, MSSQL, Oracle, o cualquier
  otro motor. También aplica cuando se necesita modificar el comportamiento de un
  conector existente (timeout, retry, SSL negotiation).
  Trigger phrases: "nuevo conector", "soporte para X database", "agregar motor",
  "implementar driver para", "ConnectorFactory".
---

# SKILL: Implementar un Conector de Base de Datos

## Antes de escribir código — checklist de análisis

1. **¿Qué driver Python usar?**
   Preferir drivers oficiales o con mantenimiento activo. Pure Python cuando sea posible.

2. **¿Cuál es el formato del DSN para este motor?**
   Definir el formato exacto antes de implementar el parser.

3. **¿Qué queries de sistema expone este motor?**
   Los scanners dependen de system views. Listar las equivalentes.

4. **¿Soporta SSL/TLS? ¿Cómo se configura?**
   Parámetros de conexión específicos del driver.

---

## Contrato obligatorio (AbstractConnector)

El nuevo conector DEBE implementar todos estos métodos sin excepción:

```python
class AbstractConnector(ABC):
    def connect(self) -> None: ...           # Establece conexión, lanza ConnectionError
    def disconnect(self) -> None: ...        # Cierra limpiamente
    def execute(self, query, params) -> list[dict]: ...  # SELECT múltiples filas
    def fetch_one(self, query, params) -> dict | None: ... # SELECT una fila
    def get_server_version(self) -> str: ...  # "15.3", "8.0.33"
    def get_engine_type(self) -> str: ...     # "postgresql", "mysql", etc.
    def is_connected(self) -> bool: ...       # Property
```

---

## Plantilla de implementación

```python
# src/dbsec/connectors/{engine}.py

import {driver}                           # Ej: psycopg2, mysql.connector, sqlite3
from typing import Any
from .base import AbstractConnector


class {Engine}Connector(AbstractConnector):
    """
    Conector para {Engine} usando {driver}.

    DSN format: {engine}://user:pass@host:port/dbname
    Permisos mínimos recomendados: {lista de permisos para auditoría}
    """

    ENGINE_TYPE = "{engine}"              # Ej: "postgresql", "mysql", "sqlite"
    DEFAULT_PORT = {puerto}               # Ej: 5432, 3306, 1433

    def __init__(self, dsn: str, timeout: int = 10) -> None:
        self._dsn     = dsn
        self._timeout = timeout
        self._conn    = None
        self._params  = self._parse_dsn(dsn)

    # ── Conexión ────────────────────────────────────────────────────

    def connect(self) -> None:
        """
        Establece la conexión al motor.
        Lanza: ConnectionError con mensaje descriptivo.
        """
        try:
            self._conn = {driver}.connect(
                host     = self._params["host"],
                port     = self._params["port"],
                user     = self._params["user"],
                password = self._params["password"],
                database = self._params["database"],
                connect_timeout = self._timeout,
                # Agregar opciones SSL específicas del driver aquí
            )
        except {driver}.OperationalError as e:
            raise ConnectionError(
                f"No se pudo conectar a {self.ENGINE_TYPE} en "
                f"{self._params['host']}:{self._params['port']} — {e}"
            ) from e

    def disconnect(self) -> None:
        """Cierra la conexión. Silencia errores de conexión ya cerrada."""
        if self._conn:
            try:
                self._conn.close()
            except Exception:
                pass
            finally:
                self._conn = None

    @property
    def is_connected(self) -> bool:
        return self._conn is not None

    # ── Ejecución de queries ─────────────────────────────────────────

    def execute(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        """
        Ejecuta query y retorna lista de dicts.
        Las columnas son las keys del dict.
        """
        self._assert_connected()
        cursor = self._conn.cursor()
        try:
            cursor.execute(query, params)
            columns = [desc[0] for desc in cursor.description] if cursor.description else []
            rows = cursor.fetchall() or []
            return [dict(zip(columns, row)) for row in rows]
        except {driver}.Error as e:
            raise RuntimeError(f"Query failed: {query[:100]}... — {e}") from e
        finally:
            cursor.close()

    def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        """Ejecuta query y retorna primer resultado o None."""
        rows = self.execute(query, params)
        return rows[0] if rows else None

    # ── Metadata del servidor ────────────────────────────────────────

    def get_server_version(self) -> str:
        """
        Retorna versión del servidor como string.
        Implementar con la query/función apropiada para el motor.
        """
        # PostgreSQL: SELECT version()
        # MySQL:      SELECT VERSION()
        # MSSQL:      SELECT @@VERSION
        row = self.fetch_one("{QUERY DE VERSIÓN}")
        return str(row.get("{COLUMNA}", "unknown")) if row else "unknown"

    def get_engine_type(self) -> str:
        return self.ENGINE_TYPE

    # ── DSN Parser ───────────────────────────────────────────────────

    def _parse_dsn(self, dsn: str) -> dict[str, Any]:
        """
        Parsear DSN en componentes de conexión.
        Formato: {engine}://user:password@host:port/database
        """
        from urllib.parse import urlparse, unquote

        parsed = urlparse(dsn)
        return {
            "host":     parsed.hostname or "localhost",
            "port":     parsed.port or self.DEFAULT_PORT,
            "user":     unquote(parsed.username or ""),
            "password": unquote(parsed.password or ""),
            "database": parsed.path.lstrip("/") or "",
        }

    def _assert_connected(self) -> None:
        if not self.is_connected:
            raise RuntimeError("Conector no inicializado. Llamar connect() primero.")

    def _mask_dsn(self) -> str:
        """Retorna DSN con contraseña oculta para logs."""
        params = self._params
        return (
            f"{self.ENGINE_TYPE}://{params['user']}:***"
            f"@{params['host']}:{params['port']}/{params['database']}"
        )
```

---

## Agregar al ConnectorFactory

```python
# src/dbsec/connectors/factory.py

from .postgres import PostgreSQLConnector
from .mysql    import MySQLConnector
from .{engine} import {Engine}Connector      # Agregar import

_ENGINE_MAP = {
    "postgresql": PostgreSQLConnector,
    "postgres":   PostgreSQLConnector,        # Alias
    "mysql":      MySQLConnector,
    "{engine}":   {Engine}Connector,          # Agregar entrada
}

class ConnectorFactory:

    @staticmethod
    def from_dsn(dsn: str) -> AbstractConnector:
        from urllib.parse import urlparse
        scheme = urlparse(dsn).scheme.lower()
        cls = _ENGINE_MAP.get(scheme)
        if not cls:
            supported = ", ".join(_ENGINE_MAP.keys())
            raise ValueError(
                f"Motor '{scheme}' no soportado. Motores disponibles: {supported}"
            )
        return cls(dsn)
```

---

## Consideraciones de SSL por motor

### PostgreSQL

```python
# Opciones SSL para psycopg2
import psycopg2

conn = psycopg2.connect(
    host=host, port=port, user=user, password=password, dbname=database,
    sslmode="require",            # disable|allow|prefer|require|verify-ca|verify-full
    sslcert="/path/to/client.crt",
    sslkey="/path/to/client.key",
    sslrootcert="/path/to/ca.crt",
)
```

### MySQL

```python
# Opciones SSL para mysql-connector-python
import mysql.connector

conn = mysql.connector.connect(
    host=host, port=port, user=user, password=password, database=database,
    ssl_disabled=False,
    ssl_ca="/path/to/ca.crt",
    ssl_cert="/path/to/client.crt",
    ssl_key="/path/to/client.key",
    ssl_verify_cert=True,
    ssl_verify_identity=True,
)
```

---

## Checklist de entrega del conector

- [ ] Hereda de `AbstractConnector`
- [ ] Todos los métodos abstractos implementados
- [ ] `connect()` lanza `ConnectionError` (no excepciones del driver)
- [ ] `execute()` retorna `list[dict]` siempre (no tuples, no None)
- [ ] `fetch_one()` retorna `dict | None` (nunca tuple)
- [ ] DSN parser maneja ausencia de puerto (usa DEFAULT_PORT)
- [ ] DSN parser maneja passwords con caracteres especiales (url-decode)
- [ ] `disconnect()` es idempotente (llamar dos veces no lanza error)
- [ ] `_mask_dsn()` oculta la contraseña para logs
- [ ] `ENGINE_TYPE` coincide con el scheme del DSN
- [ ] Registrado en `ConnectorFactory._ENGINE_MAP`
- [ ] Test de conectividad básica con mock del driver
- [ ] Test de `execute()` retornando lista de dicts
- [ ] Test de manejo de error de conexión
