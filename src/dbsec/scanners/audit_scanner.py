# src/dbsec/scanners/audit_scanner.py

from .base import AbstractScanner
from ..models.finding import Finding
from ..models.enums import Category, Severity, Status


class AuditScanner(AbstractScanner):
    """
    Verifica la configuración de logging y auditoría de eventos.

    Permisos requeridos:
        PostgreSQL: SHOW log_statement, SHOW log_connections, pg_available_extensions
        MySQL:      SHOW VARIABLES, SELECT information_schema.plugins

    Checks:
        - Plugin pgaudit instalado y en shared_preload_libraries (PG)
        - log_statement configurado correctamente (PG)
        - log_connections / log_disconnections (PG)
        - Plugin de auditoría activo (MySQL)
        - general_log habilitado (MySQL)
    """

    NAME              = "audit"
    DISPLAY_NAME      = "Auditoría / Logging"
    DESCRIPTION       = "Verifica logging de eventos y extensiones de auditoría"
    SUPPORTED_ENGINES = ("postgresql", "mysql")

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        self._report_progress(0)

        if self._engine == "postgresql":
            findings += self._check_pg_pgaudit_installed()
            self._report_progress(17)
            findings += self._check_pg_pgaudit_preload()
            self._report_progress(34)
            findings += self._check_pg_log_statement()
            self._report_progress(50)
            findings += self._check_pg_log_connections()
            self._report_progress(67)
            findings += self._check_pg_log_disconnections()
            self._report_progress(84)
            findings += self._check_pg_log_min_duration()
        elif self._engine == "mysql":
            findings += self._check_mysql_audit_plugin()
            self._report_progress(33)
            findings += self._check_mysql_general_log()
            self._report_progress(66)
            findings += self._check_mysql_slow_query_log()

        self._report_progress(100)
        return findings

    def _default_category(self) -> Category:
        return Category.AUDIT

    # ── PostgreSQL ────────────────────────────────────────────────────────────

    def _check_pg_pgaudit_installed(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one(
                "SELECT name, installed_version, default_version "
                "FROM pg_available_extensions WHERE name = 'pgaudit'"
            )
            if not row:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUDIT,
                    check="Extensión pgaudit disponible",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail="pgaudit no está disponible en este servidor PostgreSQL",
                    recommendation=(
                        "Instalar pgaudit: en Debian/Ubuntu: "
                        "apt install postgresql-<version>-pgaudit. "
                        "Luego añadir 'pgaudit' a shared_preload_libraries."
                    ),
                    raw_evidence={},
                )]
            is_installed = bool(row.get("installed_version"))
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="Extensión pgaudit instalada",
                status=Status.PASS if is_installed else Status.WARN,
                severity=Severity.INFO if is_installed else Severity.HIGH,
                detail=(
                    f"pgaudit instalado (v{row['installed_version']})"
                    if is_installed else
                    f"pgaudit disponible (v{row['default_version']}) pero no instalado"
                ),
                recommendation=(
                    "" if is_installed else
                    "Instalar la extensión: CREATE EXTENSION pgaudit; "
                    "y añadir 'pgaudit' a shared_preload_libraries."
                ),
                raw_evidence=dict(row),
            )]
        except Exception as e:
            return [self._skip("Extensión pgaudit instalada", str(e))]

    def _check_pg_pgaudit_preload(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW shared_preload_libraries")
            libs = (row.get("shared_preload_libraries") or "").lower() if row else ""
            has_pgaudit = "pgaudit" in libs
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="pgaudit en shared_preload_libraries",
                status=Status.PASS if has_pgaudit else Status.WARN,
                severity=Severity.INFO if has_pgaudit else Severity.HIGH,
                detail=f"shared_preload_libraries = {libs!r}",
                recommendation=(
                    "" if has_pgaudit else
                    "Añadir 'pgaudit' a shared_preload_libraries en postgresql.conf "
                    "y reiniciar el servidor."
                ),
                raw_evidence=dict(row) if row else {"shared_preload_libraries": libs},
            )]
        except Exception as e:
            return [self._skip("pgaudit en shared_preload_libraries", str(e))]

    def _check_pg_log_statement(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW log_statement")
            value = (row.get("log_statement") or "none").strip().lower() if row else "none"
            if value == "none":
                status, severity, rec = (
                    Status.FAIL, Severity.HIGH,
                    "Configurar log_statement = 'mod' (DML) o 'all' en postgresql.conf."
                )
            elif value == "ddl":
                status, severity, rec = (
                    Status.WARN, Severity.MEDIUM,
                    "log_statement='ddl' solo registra DDL. "
                    "Considerar 'mod' para incluir INSERT/UPDATE/DELETE."
                )
            else:
                status, severity, rec = Status.PASS, Severity.INFO, ""

            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="log_statement configurado",
                status=status,
                severity=severity,
                detail=f"log_statement = {value!r}",
                recommendation=rec,
                raw_evidence=dict(row) if row else {"log_statement": value},
            )]
        except Exception as e:
            return [self._skip("log_statement configurado", str(e))]

    def _check_pg_log_connections(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW log_connections")
            value = (row.get("log_connections") or "off").strip().lower() if row else "off"
            is_on = value == "on"
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="log_connections habilitado",
                status=Status.PASS if is_on else Status.WARN,
                severity=Severity.INFO if is_on else Severity.LOW,
                detail=f"log_connections = {value!r}",
                recommendation=(
                    "" if is_on else
                    "Habilitar log_connections = on en postgresql.conf "
                    "para registrar conexiones entrantes."
                ),
                raw_evidence=dict(row) if row else {"log_connections": value},
            )]
        except Exception as e:
            return [self._skip("log_connections habilitado", str(e))]

    def _check_pg_log_disconnections(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW log_disconnections")
            value = (row.get("log_disconnections") or "off").strip().lower() if row else "off"
            is_on = value == "on"
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="log_disconnections habilitado",
                status=Status.PASS if is_on else Status.WARN,
                severity=Severity.INFO if is_on else Severity.LOW,
                detail=f"log_disconnections = {value!r}",
                recommendation=(
                    "" if is_on else
                    "Habilitar log_disconnections = on en postgresql.conf."
                ),
                raw_evidence=dict(row) if row else {"log_disconnections": value},
            )]
        except Exception as e:
            return [self._skip("log_disconnections habilitado", str(e))]

    def _check_pg_log_min_duration(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW log_min_duration_statement")
            value = (row.get("log_min_duration_statement") or "-1").strip() if row else "-1"
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="log_min_duration_statement (slow queries)",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"log_min_duration_statement = {value!r} (−1 = deshabilitado)",
                raw_evidence=dict(row) if row else {"log_min_duration_statement": value},
            )]
        except Exception as e:
            return [self._skip("log_min_duration_statement (slow queries)", str(e))]

    # ── MySQL ─────────────────────────────────────────────────────────────────

    def _check_mysql_audit_plugin(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT plugin_name, plugin_status "
                "FROM information_schema.plugins "
                "WHERE plugin_name LIKE '%audit%'"
            )
            if not rows:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUDIT,
                    check="Plugin de auditoría instalado",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail="Ningún plugin de auditoría detectado en information_schema.plugins",
                    recommendation=(
                        "Instalar MySQL Enterprise Audit o el plugin de auditoría de MariaDB. "
                        "Alternativa: habilitar general_log para registro básico."
                    ),
                    raw_evidence={"audit_plugins": []},
                )]
            active = [r for r in rows if str(r.get("plugin_status", "")).upper() == "ACTIVE"]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="Plugin de auditoría instalado",
                status=Status.PASS if active else Status.WARN,
                severity=Severity.INFO if active else Severity.MEDIUM,
                detail=(
                    f"Plugin(s) de auditoría activos: {[r['plugin_name'] for r in active]}"
                    if active else
                    f"Plugins detectados pero inactivos: {[r['plugin_name'] for r in rows]}"
                ),
                recommendation=(
                    "" if active else
                    "Activar el plugin de auditoría: INSTALL PLUGIN audit_log SONAME 'audit_log.so';"
                ),
                raw_evidence={"audit_plugins": rows},
            )]
        except Exception as e:
            return [self._skip("Plugin de auditoría instalado", str(e))]

    def _check_mysql_general_log(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW VARIABLES LIKE 'general_log'")
            value = (row.get("Value") or "OFF").strip().upper() if row else "OFF"
            is_on = value == "ON"
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="general_log habilitado",
                status=Status.PASS if is_on else Status.WARN,
                severity=Severity.INFO if is_on else Severity.MEDIUM,
                detail=f"general_log = {value!r}",
                recommendation=(
                    "" if is_on else
                    "Habilitar general_log = ON en my.cnf o con: "
                    "SET GLOBAL general_log = 'ON';"
                ),
                raw_evidence=dict(row) if row else {"general_log": value},
            )]
        except Exception as e:
            return [self._skip("general_log habilitado", str(e))]

    def _check_mysql_slow_query_log(self) -> list[Finding]:
        try:
            row_log  = self.connector.fetch_one("SHOW VARIABLES LIKE 'slow_query_log'")
            row_time = self.connector.fetch_one("SHOW VARIABLES LIKE 'long_query_time'")
            log_val  = (row_log.get("Value") or "OFF").strip() if row_log else "OFF"
            time_val = (row_time.get("Value") or "N/A").strip() if row_time else "N/A"
            return [Finding(
                scanner=self.NAME,
                category=Category.AUDIT,
                check="Slow query log (referencia)",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"slow_query_log = {log_val!r}, long_query_time = {time_val}s",
                raw_evidence={
                    "slow_query_log": log_val,
                    "long_query_time": time_val,
                },
            )]
        except Exception as e:
            return [self._skip("Slow query log (referencia)", str(e))]
