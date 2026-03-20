# src/dbsec/scanners/rls_scanner.py

from .base import AbstractScanner
from ..models.finding import Finding
from ..models.enums import Category, Severity, Status


class RLSScanner(AbstractScanner):
    """
    Verifica la cobertura de Row Level Security (PostgreSQL únicamente).

    Permisos requeridos:
        PostgreSQL: SELECT pg_tables, pg_policies, pg_roles

    Checks:
        - Tablas de usuario sin RLS habilitado
        - Roles con BYPASSRLS activo
        - Tablas con RLS habilitado pero sin políticas definidas
        - Listado informativo de políticas activas
    """

    NAME              = "rls"
    DISPLAY_NAME      = "Row Level Security"
    DESCRIPTION       = "Verifica cobertura de Row Level Security (PostgreSQL)"
    SUPPORTED_ENGINES = ("postgresql",)

    def scan(self) -> list[Finding]:
        if self._engine != "postgresql":
            return [self._skip(
                "RLS — solo PostgreSQL",
                f"Motor {self._engine!r} no soportado para este scanner",
            )]

        findings: list[Finding] = []
        self._report_progress(0)

        findings += self._check_pg_tables_without_rls()
        self._report_progress(25)
        findings += self._check_pg_bypassrls_roles()
        self._report_progress(50)
        findings += self._check_pg_rls_without_policies()
        self._report_progress(75)
        findings += self._check_pg_active_policies()
        self._report_progress(100)
        return findings

    def _default_category(self) -> Category:
        return Category.AUTHZ

    # ── PostgreSQL ────────────────────────────────────────────────────────────

    def _check_pg_tables_without_rls(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT schemaname, tablename, rowsecurity, forcerowsecurity "
                "FROM pg_tables "
                "WHERE schemaname NOT IN ('pg_catalog','information_schema','pg_toast') "
                "ORDER BY rowsecurity DESC"
            )
            without_rls = [
                r for r in rows if not r.get("rowsecurity")
            ]
            total = len(rows)
            if without_rls:
                names = [
                    f"{r['schemaname']}.{r['tablename']}"
                    for r in without_rls[:10]
                ]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Tablas de usuario sin RLS habilitado",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=(
                        f"{len(without_rls)}/{total} tabla(s) sin RLS: "
                        f"{', '.join(names)}"
                        f"{'...' if len(without_rls) > 10 else ''}"
                    ),
                    recommendation=(
                        "Habilitar RLS en tablas con datos sensibles: "
                        "ALTER TABLE <schema>.<table> ENABLE ROW LEVEL SECURITY; "
                        "Luego definir políticas con CREATE POLICY."
                    ),
                    raw_evidence={"tables_without_rls": without_rls[:20]},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Tablas de usuario sin RLS habilitado",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"Todas las {total} tabla(s) de usuario tienen RLS habilitado",
                raw_evidence={"total_tables": total},
            )]
        except Exception as e:
            return [self._skip("Tablas de usuario sin RLS habilitado", str(e))]

    def _check_pg_bypassrls_roles(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT rolname, rolbypassrls "
                "FROM pg_roles "
                "WHERE rolbypassrls = true AND rolcanlogin = true"
            )
            names = [r["rolname"] for r in rows]
            # Los superusers tienen BYPASSRLS implícito — filtrar solo no-superuser
            non_super = self.connector.execute(
                "SELECT rolname FROM pg_roles "
                "WHERE rolbypassrls = true AND rolcanlogin = true AND rolsuper = false"
            )
            non_super_names = [r["rolname"] for r in non_super]

            if non_super_names:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Roles con BYPASSRLS y login (no superuser)",
                    status=Status.FAIL,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"{len(non_super_names)} rol(es) con BYPASSRLS explícito y LOGIN: "
                        f"{', '.join(non_super_names)}"
                    ),
                    recommendation=(
                        "Revocar BYPASSRLS de roles no administrativos: "
                        "ALTER ROLE <role> NOBYPASSRLS;"
                    ),
                    raw_evidence={"bypassrls_roles": names, "non_superuser": non_super_names},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Roles con BYPASSRLS y login (no superuser)",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=(
                    f"Ningún rol no-superuser tiene BYPASSRLS. "
                    f"Roles con BYPASSRLS total: {names}"
                ),
                raw_evidence={"bypassrls_roles": names},
            )]
        except Exception as e:
            return [self._skip("Roles con BYPASSRLS y login (no superuser)", str(e))]

    def _check_pg_rls_without_policies(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT t.schemaname, t.tablename "
                "FROM pg_tables t "
                "LEFT JOIN pg_policies p "
                "  ON t.schemaname = p.schemaname AND t.tablename = p.tablename "
                "WHERE t.rowsecurity = true "
                "  AND p.policyname IS NULL "
                "  AND t.schemaname NOT IN ('pg_catalog','information_schema')"
            )
            if rows:
                names = [f"{r['schemaname']}.{r['tablename']}" for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Tablas con RLS habilitado sin políticas definidas",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=(
                        f"{len(names)} tabla(s) con RLS=ON pero sin políticas "
                        f"(bloquean TODAS las filas): {', '.join(names[:5])}"
                    ),
                    recommendation=(
                        "Definir al menos una política para cada tabla con RLS habilitado: "
                        "CREATE POLICY <name> ON <table> USING (<expression>);"
                    ),
                    raw_evidence={"tables_rls_no_policies": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Tablas con RLS habilitado sin políticas definidas",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Todas las tablas con RLS tienen al menos una política definida",
                raw_evidence={"tables_rls_no_policies": []},
            )]
        except Exception as e:
            return [self._skip("Tablas con RLS habilitado sin políticas definidas", str(e))]

    def _check_pg_active_policies(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT schemaname, tablename, policyname, permissive, roles, cmd "
                "FROM pg_policies "
                "ORDER BY schemaname, tablename "
                "LIMIT 50"
            )
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Políticas RLS activas (referencia)",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"{len(rows)} política(s) RLS definidas en el servidor",
                raw_evidence={"policies": rows},
            )]
        except Exception as e:
            return [self._skip("Políticas RLS activas (referencia)", str(e))]
