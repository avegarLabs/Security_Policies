# tests/conftest.py
"""
Fixtures compartidos por todos los tests de DBSec CLI.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest

from dbsec.connectors.base import AbstractConnector
from dbsec.models.enums import Category, Severity, Status
from dbsec.models.finding import Finding
from dbsec.models.report import AuditMeta, AuditReport, AuditSummary


# ── Connector mock ────────────────────────────────────────────────────────────

class MockConnector(AbstractConnector):
    """
    Conector falso para tests unitarios de scanners.
    Permite configurar respuestas por query.
    """

    def __init__(self, engine: str = "postgresql") -> None:
        self._engine   = engine
        self._connected = True
        self._responses: dict[str, list[dict[str, Any]]] = {}

    # AbstractConnector API
    def connect(self) -> None:
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    @property
    def is_connected(self) -> bool:
        return self._connected

    def execute(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        key = self._query_key(query)
        for pattern, rows in self._responses.items():
            if pattern in key:
                return rows
        return []

    def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        rows = self.execute(query, params)
        return rows[0] if rows else None

    def get_server_version(self) -> str:
        return "15.3" if self._engine == "postgresql" else "8.0.33"

    def get_engine_type(self) -> str:
        return self._engine

    def _mask_dsn(self) -> str:
        return f"{self._engine}://user:***@localhost:5432/testdb"

    def _parse_dsn(self, dsn: str) -> dict[str, Any]:
        return {"host": "localhost", "port": 5432, "user": "user",
                "password": "", "database": "testdb"}

    # Helpers para configurar respuestas en tests
    def set_response(self, query_fragment: str, rows: list[dict[str, Any]]) -> None:
        """Registra una respuesta para cualquier query que contenga query_fragment."""
        self._responses[query_fragment.lower()] = rows

    def set_error(self, query_fragment: str) -> None:
        """Hace que las queries que contengan query_fragment lancen RuntimeError."""
        self._responses[query_fragment.lower()] = None  # type: ignore

    def execute(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:  # type: ignore[override]
        key = self._query_key(query)
        for pattern, rows in self._responses.items():
            if pattern in key:
                if rows is None:
                    raise RuntimeError(f"Simulated query error for: {pattern}")
                return rows
        return []

    @staticmethod
    def _query_key(query: str) -> str:
        return " ".join(query.lower().split())


@pytest.fixture
def pg_connector() -> MockConnector:
    """MockConnector configurado como PostgreSQL."""
    return MockConnector(engine="postgresql")


@pytest.fixture
def mysql_connector() -> MockConnector:
    """MockConnector configurado como MySQL."""
    return MockConnector(engine="mysql")


# ── Finding fixtures ──────────────────────────────────────────────────────────

@pytest.fixture
def sample_findings() -> list[Finding]:
    return [
        Finding(
            scanner="ssl", category=Category.SSL,
            check="SSL habilitado en el servidor",
            status=Status.PASS, severity=Severity.INFO,
            detail="ssl = 'on'",
        ),
        Finding(
            scanner="ssl", category=Category.SSL,
            check="SSL requerido en pg_hba.conf",
            status=Status.WARN, severity=Severity.HIGH,
            detail="3 reglas 'host' sin SSL encontradas",
            recommendation="Reemplazar reglas 'host' por 'hostssl' en pg_hba.conf",
            raw_evidence={"insecure_host_rules": [{"type": "host", "address": "0.0.0.0/0"}]},
        ),
        Finding(
            scanner="privs", category=Category.AUTHZ,
            check="Usuario de auditoría es SUPERUSER",
            status=Status.FAIL, severity=Severity.CRITICAL,
            detail="El usuario 'auditor' tiene SUPERUSER",
            recommendation="Usar un usuario sin SUPERUSER",
            raw_evidence={"rolsuper": True},
        ),
    ]


@pytest.fixture
def sample_report(sample_findings) -> AuditReport:
    meta = AuditMeta(
        engine="PostgreSQL",
        version="15.3",
        host="localhost:5432",
        database="testdb",
        user="auditor",
        dsn_masked="postgresql://auditor:***@localhost:5432/testdb",
        scan_duration_ms=1234,
        timestamp=datetime(2025, 1, 15, 10, 0, 0, tzinfo=timezone.utc),
    )
    return AuditReport(meta=meta, findings=sample_findings)
