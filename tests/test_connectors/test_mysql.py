# tests/test_connectors/test_mysql.py

from unittest.mock import MagicMock, patch

import pytest

from dbsec.connectors.mysql import MySQLConnector


# ── Fixtures ────────────────────────────────────────────────────────────────

DSN_BASIC   = "mysql://auditor:s3cr3t@localhost:3306/appdb"
DSN_NO_PORT = "mysql://auditor:s3cr3t@localhost/appdb"
DSN_SSL     = "mysql://auditor:s3cr3t@localhost:3306/appdb?ssl_ca=/etc/ca.crt&ssl_verify_cert=true"
DSN_SPECIAL = "mysql://auditor:p%40ss%21@localhost:3306/appdb"  # p@ss!


# ── Tests de _parse_dsn ──────────────────────────────────────────────────────

class TestParseDsn:
    def test_parses_all_components(self):
        conn = MySQLConnector(DSN_BASIC)
        p = conn._params
        assert p["host"]     == "localhost"
        assert p["port"]     == 3306
        assert p["user"]     == "auditor"
        assert p["password"] == "s3cr3t"
        assert p["database"] == "appdb"

    def test_default_port_when_absent(self):
        conn = MySQLConnector(DSN_NO_PORT)
        assert conn._params["port"] == 3306

    def test_url_decodes_password(self):
        conn = MySQLConnector(DSN_SPECIAL)
        assert conn._params["password"] == "p@ss!"

    def test_parses_ssl_ca_query_param(self):
        conn = MySQLConnector(DSN_SSL)
        assert conn._params["ssl_kwargs"].get("ssl_ca") == "/etc/ca.crt"

    def test_parses_ssl_verify_cert_as_bool(self):
        conn = MySQLConnector(DSN_SSL)
        assert conn._params["ssl_kwargs"].get("ssl_verify_cert") is True

    def test_no_ssl_kwargs_when_no_query(self):
        conn = MySQLConnector(DSN_BASIC)
        assert conn._params["ssl_kwargs"] == {}


# ── Tests de _mask_dsn ───────────────────────────────────────────────────────

class TestMaskDsn:
    def test_hides_password(self):
        conn = MySQLConnector(DSN_BASIC)
        masked = conn._mask_dsn()
        assert "s3cr3t" not in masked
        assert "***" in masked
        assert "auditor" in masked
        assert "localhost" in masked
        assert "appdb" in masked


# ── Tests de connect ─────────────────────────────────────────────────────────

class TestConnect:
    @patch("src.dbsec.connectors.mysql.mysql.connector.connect")
    def test_connect_sets_connection(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.is_connected.return_value = True
        mock_connect.return_value = mock_conn

        conn = MySQLConnector(DSN_BASIC)
        conn.connect()

        assert conn.is_connected is True
        mock_connect.assert_called_once()

    @patch("src.dbsec.connectors.mysql.mysql.connector.connect")
    def test_connect_raises_connection_error_on_interface_error(self, mock_connect):
        import mysql.connector.errors
        mock_connect.side_effect = mysql.connector.errors.InterfaceError(
            "Can't connect to MySQL"
        )

        conn = MySQLConnector(DSN_BASIC)
        with pytest.raises(ConnectionError, match="MySQL"):
            conn.connect()

    @patch("src.dbsec.connectors.mysql.mysql.connector.connect")
    def test_connect_raises_connection_error_on_database_error(self, mock_connect):
        import mysql.connector.errors
        mock_connect.side_effect = mysql.connector.errors.DatabaseError(
            "Access denied"
        )

        conn = MySQLConnector(DSN_BASIC)
        with pytest.raises(ConnectionError, match="MySQL"):
            conn.connect()


# ── Tests de disconnect ──────────────────────────────────────────────────────

class TestDisconnect:
    @patch("src.dbsec.connectors.mysql.mysql.connector.connect")
    def test_disconnect_clears_connection(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.is_connected.return_value = True
        mock_connect.return_value = mock_conn

        conn = MySQLConnector(DSN_BASIC)
        conn.connect()
        conn.disconnect()

        assert conn._conn is None

    def test_disconnect_is_idempotent(self):
        conn = MySQLConnector(DSN_BASIC)
        conn.disconnect()
        conn.disconnect()

    @patch("src.dbsec.connectors.mysql.mysql.connector.connect")
    def test_disconnect_silences_close_errors(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.is_connected.return_value = True
        mock_conn.close.side_effect = Exception("ya cerrada")
        mock_connect.return_value = mock_conn

        conn = MySQLConnector(DSN_BASIC)
        conn.connect()
        conn.disconnect()  # No debe propagar

        assert conn._conn is None


# ── Tests de execute ─────────────────────────────────────────────────────────

class TestExecute:
    def _make_connected(self) -> MySQLConnector:
        conn = MySQLConnector(DSN_BASIC)
        mock_conn = MagicMock()
        mock_conn.is_connected.return_value = True
        conn._conn = mock_conn
        return conn

    def test_execute_returns_list_of_dicts(self):
        conn = self._make_connected()

        mock_cursor = MagicMock()
        mock_cursor.fetchall.return_value = [
            {"Variable_name": "have_ssl", "Value": "YES"},
            {"Variable_name": "ssl_cipher", "Value": "TLS_AES_256"},
        ]
        conn._conn.cursor.return_value = mock_cursor

        rows = conn.execute("SHOW VARIABLES LIKE 'ssl%'")
        assert isinstance(rows, list)
        assert len(rows) == 2
        assert rows[0]["Variable_name"] == "have_ssl"

    def test_execute_returns_empty_list_when_no_rows(self):
        conn = self._make_connected()

        mock_cursor = MagicMock()
        mock_cursor.fetchall.return_value = []
        conn._conn.cursor.return_value = mock_cursor

        rows = conn.execute("SHOW VARIABLES LIKE 'nonexistent%'")
        assert rows == []

    def test_execute_raises_runtime_error_on_query_failure(self):
        import mysql.connector
        conn = self._make_connected()

        mock_cursor = MagicMock()
        mock_cursor.execute.side_effect = mysql.connector.Error("syntax error")
        conn._conn.cursor.return_value = mock_cursor

        with pytest.raises(RuntimeError, match="Query falló"):
            conn.execute("BAD SQL")

    def test_execute_raises_if_not_connected(self):
        conn = MySQLConnector(DSN_BASIC)
        with pytest.raises(RuntimeError, match="connect()"):
            conn.execute("SELECT 1")


# ── Tests de get_server_version ──────────────────────────────────────────────

class TestGetServerVersion:
    @patch.object(MySQLConnector, "fetch_one")
    def test_returns_version_string(self, mock_fetch):
        mock_fetch.return_value = {"version": "8.0.33"}
        conn = MySQLConnector(DSN_BASIC)
        assert conn.get_server_version() == "8.0.33"

    @patch.object(MySQLConnector, "fetch_one")
    def test_returns_unknown_on_none(self, mock_fetch):
        mock_fetch.return_value = None
        conn = MySQLConnector(DSN_BASIC)
        assert conn.get_server_version() == "unknown"

    @patch.object(MySQLConnector, "fetch_one")
    def test_returns_unknown_on_exception(self, mock_fetch):
        mock_fetch.side_effect = RuntimeError("no perms")
        conn = MySQLConnector(DSN_BASIC)
        assert conn.get_server_version() == "unknown"


# ── Tests de get_engine_type ─────────────────────────────────────────────────

def test_get_engine_type():
    conn = MySQLConnector(DSN_BASIC)
    assert conn.get_engine_type() == "mysql"
