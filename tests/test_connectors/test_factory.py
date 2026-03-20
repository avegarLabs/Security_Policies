# tests/test_connectors/test_factory.py

import pytest

from dbsec.connectors.factory import ConnectorFactory
from dbsec.connectors.mysql import MySQLConnector
from dbsec.connectors.postgres import PostgreSQLConnector


# ── Tests de from_dsn ────────────────────────────────────────────────────────

class TestFromDsn:
    def test_returns_postgresql_connector_for_postgresql_scheme(self):
        conn = ConnectorFactory.from_dsn("postgresql://u:p@host:5432/db")
        assert isinstance(conn, PostgreSQLConnector)

    def test_returns_postgresql_connector_for_postgres_alias(self):
        conn = ConnectorFactory.from_dsn("postgres://u:p@host:5432/db")
        assert isinstance(conn, PostgreSQLConnector)

    def test_returns_mysql_connector_for_mysql_scheme(self):
        conn = ConnectorFactory.from_dsn("mysql://u:p@host:3306/db")
        assert isinstance(conn, MySQLConnector)

    def test_raises_value_error_for_unsupported_engine(self):
        with pytest.raises(ValueError, match="no soportado"):
            ConnectorFactory.from_dsn("sqlite:///local.db")

    def test_raises_value_error_for_empty_dsn(self):
        with pytest.raises(ValueError, match="vacío"):
            ConnectorFactory.from_dsn("")

    def test_raises_value_error_for_whitespace_dsn(self):
        with pytest.raises(ValueError, match="vacío"):
            ConnectorFactory.from_dsn("   ")

    def test_raises_value_error_for_dsn_without_scheme(self):
        with pytest.raises(ValueError, match="scheme"):
            ConnectorFactory.from_dsn("localhost:5432/db")

    def test_propagates_timeout_to_connector(self):
        conn = ConnectorFactory.from_dsn("postgresql://u:p@host/db", timeout=30)
        assert conn._timeout == 30

    def test_default_timeout_is_10(self):
        conn = ConnectorFactory.from_dsn("postgresql://u:p@host/db")
        assert conn._timeout == 10

    def test_error_message_lists_supported_engines(self):
        with pytest.raises(ValueError) as exc_info:
            ConnectorFactory.from_dsn("mssql://u:p@host/db")
        assert "postgresql" in str(exc_info.value)
        assert "mysql" in str(exc_info.value)


# ── Tests de supported_engines ───────────────────────────────────────────────

class TestSupportedEngines:
    def test_returns_list(self):
        engines = ConnectorFactory.supported_engines()
        assert isinstance(engines, list)

    def test_contains_postgresql(self):
        assert "postgresql" in ConnectorFactory.supported_engines()

    def test_contains_mysql(self):
        assert "mysql" in ConnectorFactory.supported_engines()

    def test_contains_postgres_alias(self):
        assert "postgres" in ConnectorFactory.supported_engines()

    def test_is_sorted(self):
        engines = ConnectorFactory.supported_engines()
        assert engines == sorted(engines)
