# tests/test_scanners/test_ssl_scanner.py

import pytest

from dbsec.models.enums import Severity, Status
from dbsec.scanners.ssl_scanner import SSLScanner
from tests.conftest import MockConnector


# ── PostgreSQL ────────────────────────────────────────────────────────────────

class TestSSLScannerPostgres:

    def test_ssl_enabled_pass(self, pg_connector: MockConnector):
        pg_connector.set_response("show ssl", [{"ssl": "on"}])
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner._check_pg_ssl_enabled()
        assert len(findings) == 1
        assert findings[0].status == Status.PASS
        assert findings[0].severity == Severity.INFO

    def test_ssl_enabled_fail(self, pg_connector: MockConnector):
        pg_connector.set_response("show ssl", [{"ssl": "off"}])
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner._check_pg_ssl_enabled()
        assert findings[0].status == Status.FAIL
        assert findings[0].severity == Severity.CRITICAL

    def test_ssl_required_pass_no_host_rules(self, pg_connector: MockConnector):
        pg_connector.set_response("pg_hba_file_rules", [])
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner._check_pg_ssl_required()
        assert findings[0].status == Status.PASS

    def test_ssl_required_warn_with_host_rules(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "pg_hba_file_rules",
            [{"type": "host", "address": "0.0.0.0/0", "auth_method": "scram-sha-256"}],
        )
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner._check_pg_ssl_required()
        assert findings[0].status == Status.WARN
        assert findings[0].severity == Severity.HIGH

    def test_tls_version_pass(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "ssl_min_protocol_version",
            [{"ssl_min_protocol_version": "TLSv1.2"}],
        )
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner._check_pg_tls_version()
        assert findings[0].status == Status.PASS

    def test_tls_version_fail_tlsv1(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "ssl_min_protocol_version",
            [{"ssl_min_protocol_version": "TLSv1"}],
        )
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner._check_pg_tls_version()
        assert findings[0].status == Status.FAIL
        assert findings[0].severity == Severity.HIGH

    def test_scan_returns_findings_no_error(self, pg_connector: MockConnector):
        """scan() no debe lanzar excepciones aunque no haya respuesta configurada."""
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner.scan()
        assert isinstance(findings, list)
        # Sin respuestas configuradas → findings vacíos o con defaults
        for f in findings:
            assert f.scanner == "ssl"

    def test_query_error_returns_skip(self, pg_connector: MockConnector):
        pg_connector.set_error("show ssl")
        scanner = SSLScanner(connector=pg_connector)
        findings = scanner._check_pg_ssl_enabled()
        assert findings[0].status == Status.SKIP


# ── MySQL ─────────────────────────────────────────────────────────────────────

class TestSSLScannerMySQL:

    def test_ssl_enabled_pass(self, mysql_connector: MockConnector):
        mysql_connector.set_response("have_ssl", [{"Value": "YES"}])
        scanner = SSLScanner(connector=mysql_connector)
        findings = scanner._check_mysql_ssl_enabled()
        assert findings[0].status == Status.PASS

    def test_ssl_enabled_fail(self, mysql_connector: MockConnector):
        mysql_connector.set_response("have_ssl", [{"Value": "NO"}])
        scanner = SSLScanner(connector=mysql_connector)
        findings = scanner._check_mysql_ssl_enabled()
        assert findings[0].status == Status.FAIL
        assert findings[0].severity == Severity.CRITICAL

    def test_secure_transport_pass(self, mysql_connector: MockConnector):
        mysql_connector.set_response("require_secure_transport", [{"Value": "ON"}])
        scanner = SSLScanner(connector=mysql_connector)
        findings = scanner._check_mysql_secure_transport()
        assert findings[0].status == Status.PASS

    def test_secure_transport_warn(self, mysql_connector: MockConnector):
        mysql_connector.set_response("require_secure_transport", [{"Value": "OFF"}])
        scanner = SSLScanner(connector=mysql_connector)
        findings = scanner._check_mysql_secure_transport()
        assert findings[0].status == Status.WARN

    def test_scan_mysql_no_error(self, mysql_connector: MockConnector):
        scanner = SSLScanner(connector=mysql_connector)
        findings = scanner.scan()
        assert isinstance(findings, list)
        for f in findings:
            assert f.scanner == "ssl"
