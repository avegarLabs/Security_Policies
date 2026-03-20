# tests/test_connectors/test_postgres.py

from unittest.mock import MagicMock, patch

import pytest

from dbsec.connectors.postgres import PostgreSQLConnector


# ── Fixtures ────────────────────────────────────────────────────────────────

DSN_BASIC    = "postgresql://auditor:s3cr3t@localhost:5432/appdb"
DSN_SSL      = "postgresql://auditor:s3cr3t@localhost:5432/appdb?sslmode=require"
DSN_NO_PORT  = "postgresql://auditor:s3cr3t@localhost/appdb"
DSN_SPECIAL  = "postgresql://auditor:p%40ss%21@localhost:5432/appdb"  # p@ss!


# ── Tests de _parse_dsn ──────────────────────────────────────────────────────

class TestParseDsn:
    def test_parses_all_components(self):
        conn = PostgreSQLConnector(DSN_BASIC)
        p = conn._params
        assert p["host"]     == "localhost"
        assert p["port"]     == 5432
        assert p["user"]     == "auditor"
        assert p["password"] == "s3cr3t"
        assert p["database"] == "appdb"

    def test_default_port_when_absent(self):
        conn = PostgreSQLConnector(DSN_NO_PORT)
        assert conn._params["port"] == 5432

    def test_url_decodes_password(self):
        conn = PostgreSQLConnector(DSN_SPECIAL)
        assert conn._params["password"] == "p@ss!"

    def test_parses_sslmode_query_param(self):
        conn = PostgreSQLConnector(DSN_SSL)
        assert conn._params["ssl_kwargs"].get("sslmode") == "require"

    def test_no_ssl_kwargs_when_no_query(self):
        conn = PostgreSQLConnector(DSN_BASIC)
        assert conn._params["ssl_kwargs"] == {}


# ── Tests de _mask_dsn ───────────────────────────────────────────────────────

class TestMaskDsn:
    def test_hides_password(self):
        conn = PostgreSQLConnector(DSN_BASIC)
        masked = conn._mask_dsn()
        assert "s3cr3t" not in masked
        assert "***" in masked
        assert "auditor" in masked
        assert "localhost" in masked
        assert "appdb" in masked


# ── Tests de connect ─────────────────────────────────────────────────────────

class TestConnect:
    @patch("src.dbsec.connectors.postgres.psycopg2.connect")
    def test_connect_sets_connection(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.closed = 0
        mock_connect.return_value = mock_conn

        conn = PostgreSQLConnector(DSN_BASIC)
        conn.connect()

        assert conn.is_connected is True
        mock_connect.assert_called_once()

    @patch("src.dbsec.connectors.postgres.psycopg2.connect")
    def test_connect_sets_autocommit(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.closed = 0
        mock_connect.return_value = mock_conn

        conn = PostgreSQLConnector(DSN_BASIC)
        conn.connect()

        assert mock_conn.autocommit is True

    @patch("src.dbsec.connectors.postgres.psycopg2.connect")
    def test_connect_raises_connection_error_on_failure(self, mock_connect):
        import psycopg2
        mock_connect.side_effect = psycopg2.OperationalError("connection refused")

        conn = PostgreSQLConnector(DSN_BASIC)
        with pytest.raises(ConnectionError, match="PostgreSQL"):
            conn.connect()


# ── Tests de disconnect ──────────────────────────────────────────────────────

class TestDisconnect:
    @patch("src.dbsec.connectors.postgres.psycopg2.connect")
    def test_disconnect_clears_connection(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.closed = 0
        mock_connect.return_value = mock_conn

        conn = PostgreSQLConnector(DSN_BASIC)
        conn.connect()
        conn.disconnect()

        assert conn._conn is None

    def test_disconnect_is_idempotent(self):
        conn = PostgreSQLConnector(DSN_BASIC)
        # Sin haber llamado connect() — no debe lanzar
        conn.disconnect()
        conn.disconnect()

    @patch("src.dbsec.connectors.postgres.psycopg2.connect")
    def test_disconnect_silences_close_errors(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.closed = 0
        mock_conn.close.side_effect = Exception("ya estaba cerrada")
        mock_connect.return_value = mock_conn

        conn = PostgreSQLConnector(DSN_BASIC)
        conn.connect()
        conn.disconnect()  # No debe propagar la excepción

        assert conn._conn is None


# ── Tests de execute ─────────────────────────────────────────────────────────

class TestExecute:
    def _make_connected(self) -> PostgreSQLConnector:
        """Helper: retorna un conector con _conn mockeado."""
        conn = PostgreSQLConnector(DSN_BASIC)
        mock_conn = MagicMock()
        mock_conn.closed = 0
        conn._conn = mock_conn
        return conn

    def test_execute_returns_list_of_dicts(self):
        conn = self._make_connected()

        mock_cursor = MagicMock()
        mock_cursor.__enter__ = lambda s: mock_cursor
        mock_cursor.__exit__ = MagicMock(return_value=False)
        mock_cursor.fetchall.return_value = [
            {"ssl": "on", "port": 5432},
            {"ssl": "off", "port": 5433},
        ]
        conn._conn.cursor.return_value = mock_cursor

        rows = conn.execute("SELECT ssl, port FROM pg_settings")
        assert isinstance(rows, list)
        assert len(rows) == 2
        assert rows[0]["ssl"] == "on"

    def test_execute_returns_empty_list_when_no_rows(self):
        conn = self._make_connected()

        mock_cursor = MagicMock()
        mock_cursor.__enter__ = lambda s: mock_cursor
        mock_cursor.__exit__ = MagicMock(return_value=False)
        mock_cursor.fetchall.return_value = []
        conn._conn.cursor.return_value = mock_cursor

        rows = conn.execute("SELECT 1 WHERE false")
        assert rows == []

    def test_execute_raises_runtime_error_on_query_failure(self):
        import psycopg2
        conn = self._make_connected()

        mock_cursor = MagicMock()
        mock_cursor.__enter__ = lambda s: mock_cursor
        mock_cursor.__exit__ = MagicMock(return_value=False)
        mock_cursor.execute.side_effect = psycopg2.Error("syntax error")
        conn._conn.cursor.return_value = mock_cursor

        with pytest.raises(RuntimeError, match="Query falló"):
            conn.execute("SELECT bad sql")

    def test_execute_raises_if_not_connected(self):
        conn = PostgreSQLConnector(DSN_BASIC)
        with pytest.raises(RuntimeError, match="connect()"):
            conn.execute("SELECT 1")


# ── Tests de get_server_version ──────────────────────────────────────────────

class TestGetServerVersion:
    @patch.object(PostgreSQLConnector, "fetch_one")
    def test_returns_version_string(self, mock_fetch):
        mock_fetch.return_value = {"version": "15.3"}
        conn = PostgreSQLConnector(DSN_BASIC)
        assert conn.get_server_version() == "15.3"

    @patch.object(PostgreSQLConnector, "fetch_one")
    def test_returns_unknown_on_none(self, mock_fetch):
        mock_fetch.return_value = None
        conn = PostgreSQLConnector(DSN_BASIC)
        assert conn.get_server_version() == "unknown"

    @patch.object(PostgreSQLConnector, "fetch_one")
    def test_returns_unknown_on_exception(self, mock_fetch):
        mock_fetch.side_effect = RuntimeError("no perms")
        conn = PostgreSQLConnector(DSN_BASIC)
        assert conn.get_server_version() == "unknown"


# ── Tests de get_engine_type ─────────────────────────────────────────────────

def test_get_engine_type():
    conn = PostgreSQLConnector(DSN_BASIC)
    assert conn.get_engine_type() == "postgresql"
