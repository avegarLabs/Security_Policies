# tests/test_scanners/test_privilege_scanner.py

import pytest

from dbsec.models.enums import Severity, Status
from dbsec.scanners.privilege_scanner import PrivilegeScanner
from tests.conftest import MockConnector


class TestPrivilegeScannerPostgres:

    def test_current_user_superuser_fail(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "current_user",
            [{"rolname": "admin", "rolsuper": True, "rolcreaterole": False,
              "rolcreatedb": False, "rolbypassrls": False}],
        )
        scanner = PrivilegeScanner(connector=pg_connector)
        findings = scanner._check_pg_current_user_privs()
        assert findings[0].status == Status.FAIL
        assert findings[0].severity == Severity.CRITICAL

    def test_current_user_no_privs_pass(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "current_user",
            [{"rolname": "auditor", "rolsuper": False, "rolcreaterole": False,
              "rolcreatedb": False, "rolbypassrls": False}],
        )
        scanner = PrivilegeScanner(connector=pg_connector)
        findings = scanner._check_pg_current_user_privs()
        assert findings[0].status == Status.PASS

    def test_superuser_roles_excess(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "rolsuper = true",
            [{"rolname": "postgres"}, {"rolname": "evil_admin"}],
        )
        scanner = PrivilegeScanner(connector=pg_connector)
        findings = scanner._check_pg_superuser_roles()
        assert findings[0].status == Status.WARN
        assert "evil_admin" in findings[0].detail

    def test_superuser_roles_only_postgres_pass(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "rolsuper = true",
            [{"rolname": "postgres"}],
        )
        scanner = PrivilegeScanner(connector=pg_connector)
        findings = scanner._check_pg_superuser_roles()
        assert findings[0].status == Status.PASS

    def test_public_schema_warn(self, pg_connector: MockConnector):
        pg_connector.set_response(
            "has_schema_privilege",
            [{"public_can_create": True}],
        )
        scanner = PrivilegeScanner(connector=pg_connector)
        findings = scanner._check_pg_public_schema()
        assert findings[0].status == Status.WARN
        assert findings[0].severity == Severity.MEDIUM

    def test_query_error_returns_skip(self, pg_connector: MockConnector):
        pg_connector.set_error("current_user")
        scanner = PrivilegeScanner(connector=pg_connector)
        findings = scanner._check_pg_current_user_privs()
        assert findings[0].status == Status.SKIP

    def test_scan_no_exception(self, pg_connector: MockConnector):
        scanner = PrivilegeScanner(connector=pg_connector)
        findings = scanner.scan()
        assert isinstance(findings, list)
        for f in findings:
            assert f.scanner == "privs"


class TestPrivilegeScannerMySQL:

    def test_all_privileges_fail(self, mysql_connector: MockConnector):
        mysql_connector.set_response(
            "grants for current_user",
            [{"Grants for root@%": "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%'"}],
        )
        scanner = PrivilegeScanner(connector=mysql_connector)
        findings = scanner._check_mysql_current_user_privs()
        assert findings[0].status == Status.FAIL
        assert findings[0].severity == Severity.CRITICAL

    def test_no_excess_privs_pass(self, mysql_connector: MockConnector):
        mysql_connector.set_response(
            "grants for current_user",
            [{"Grants for auditor@%": "GRANT SELECT ON mysql.* TO 'auditor'@'%'"}],
        )
        scanner = PrivilegeScanner(connector=mysql_connector)
        findings = scanner._check_mysql_current_user_privs()
        assert findings[0].status == Status.PASS
