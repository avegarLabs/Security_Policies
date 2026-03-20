# src/dbsec/scanners/privilege_scanner.py

from .base import AbstractScanner
from ..models.finding import Finding
from ..models.enums import Category, Severity, Status


class PrivilegeScanner(AbstractScanner):
    """
    Verifica privilegios excesivos y roles inseguros.

    Permisos requeridos:
        PostgreSQL: SELECT pg_roles, information_schema.role_table_grants
        MySQL:      SELECT mysql.user, mysql.db, SHOW GRANTS FOR CURRENT_USER()

    Checks:
        - Usuario de auditoría es SUPERUSER (PG) / ALL PRIVILEGES (MySQL)
        - Roles con SUPERUSER activos (PG) / usuarios con privilegios globales (MySQL)
        - Schema public con CREATE abierto (PG) / wildcard grants (MySQL)
        - Grants excesivos sobre tablas de usuario
    """

    NAME              = "privs"
    DISPLAY_NAME      = "Privilegios"
    DESCRIPTION       = "Verifica privilegios excesivos y roles inseguros"
    SUPPORTED_ENGINES = ("postgresql", "mysql")

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        self._report_progress(0)

        if self._engine == "postgresql":
            findings += self._check_pg_current_user_privs()
            self._report_progress(20)
            findings += self._check_pg_superuser_roles()
            self._report_progress(40)
            findings += self._check_pg_public_schema()
            self._report_progress(60)
            findings += self._check_pg_public_table_grants()
            self._report_progress(80)
            findings += self._check_pg_column_grants()
        elif self._engine == "mysql":
            findings += self._check_mysql_current_user_privs()
            self._report_progress(33)
            findings += self._check_mysql_global_privs()
            self._report_progress(66)
            findings += self._check_mysql_wildcard_grants()

        self._report_progress(100)
        return findings

    def _default_category(self) -> Category:
        return Category.AUTHZ

    # ── PostgreSQL ────────────────────────────────────────────────────────────

    def _check_pg_current_user_privs(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one(
                "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls "
                "FROM pg_roles WHERE rolname = CURRENT_USER"
            )
            if not row:
                return [self._skip("Usuario actual es SUPERUSER", "No se encontró el rol actual")]

            is_super      = bool(row.get("rolsuper"))
            can_create_role = bool(row.get("rolcreaterole"))
            can_create_db   = bool(row.get("rolcreatedb"))
            bypass_rls      = bool(row.get("rolbypassrls"))

            if is_super:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Usuario de auditoría es SUPERUSER",
                    status=Status.FAIL,
                    severity=Severity.CRITICAL,
                    detail=f"El usuario {row['rolname']!r} tiene SUPERUSER — acceso total sin restricciones",
                    recommendation=(
                        "Usar un usuario de auditoría sin SUPERUSER. "
                        "Otorgar solo pg_monitor y SELECT en vistas del catálogo necesarias."
                    ),
                    raw_evidence=dict(row),
                )]

            warnings: list[str] = []
            if can_create_role:
                warnings.append("CREATEROLE")
            if can_create_db:
                warnings.append("CREATEDB")
            if bypass_rls:
                warnings.append("BYPASSRLS")

            if warnings:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Usuario de auditoría tiene privilegios elevados",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=f"El usuario {row['rolname']!r} tiene: {', '.join(warnings)}",
                    recommendation=(
                        "Revocar privilegios innecesarios del usuario de auditoría: "
                        f"ALTER ROLE {row['rolname']} NO{' NO'.join(warnings)};"
                    ),
                    raw_evidence=dict(row),
                )]

            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Usuario de auditoría es SUPERUSER",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"El usuario {row['rolname']!r} no tiene privilegios elevados",
                raw_evidence=dict(row),
            )]
        except Exception as e:
            return [self._skip("Usuario de auditoría es SUPERUSER", str(e))]

    def _check_pg_superuser_roles(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT rolname FROM pg_roles "
                "WHERE rolsuper = true AND rolcanlogin = true"
            )
            names = [r["rolname"] for r in rows]
            # Solo 'postgres' debería tener SUPERUSER
            excess = [n for n in names if n != "postgres"]
            if excess:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Roles con SUPERUSER que pueden hacer login",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=f"Roles con SUPERUSER y LOGIN: {', '.join(names)} "
                           f"({len(excess)} adicional(es) además de 'postgres')",
                    recommendation=(
                        "Revocar SUPERUSER de roles no administrativos: "
                        f"ALTER ROLE <role> NOSUPERUSER;"
                    ),
                    raw_evidence={"superuser_roles": names, "excess": excess},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Roles con SUPERUSER que pueden hacer login",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"Solo el rol 'postgres' tiene SUPERUSER con LOGIN: {names}",
                raw_evidence={"superuser_roles": names},
            )]
        except Exception as e:
            return [self._skip("Roles con SUPERUSER que pueden hacer login", str(e))]

    def _check_pg_public_schema(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one(
                "SELECT has_schema_privilege('PUBLIC', 'public', 'CREATE') AS public_can_create"
            )
            can_create = bool(row.get("public_can_create")) if row else False
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Schema 'public' permite CREATE a PUBLIC",
                status=Status.WARN if can_create else Status.PASS,
                severity=Severity.MEDIUM if can_create else Severity.INFO,
                detail=(
                    "PUBLIC puede crear objetos en el schema 'public' "
                    "(comportamiento por defecto en PostgreSQL < 15)"
                    if can_create else
                    "PUBLIC no puede crear objetos en el schema 'public'"
                ),
                recommendation=(
                    "" if not can_create else
                    "Revocar el privilegio CREATE del schema público: "
                    "REVOKE CREATE ON SCHEMA public FROM PUBLIC;"
                ),
                raw_evidence=dict(row) if row else {"public_can_create": can_create},
            )]
        except Exception as e:
            return [self._skip("Schema 'public' permite CREATE a PUBLIC", str(e))]

    def _check_pg_public_table_grants(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT grantee, table_schema, table_name, privilege_type "
                "FROM information_schema.role_table_grants "
                "WHERE grantee = 'PUBLIC' "
                "AND table_schema NOT IN ('pg_catalog', 'information_schema')"
            )
            if rows:
                tables = list({f"{r['table_schema']}.{r['table_name']}" for r in rows})
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Grants de PUBLIC sobre tablas de usuario",
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    detail=(
                        f"PUBLIC tiene acceso a {len(tables)} tabla(s) de usuario: "
                        f"{', '.join(tables[:5])}{'...' if len(tables) > 5 else ''}"
                    ),
                    recommendation=(
                        "Revocar grants de PUBLIC sobre tablas de usuario: "
                        "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;"
                    ),
                    raw_evidence={"grants": rows[:20]},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Grants de PUBLIC sobre tablas de usuario",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="PUBLIC no tiene grants sobre tablas de usuario",
                raw_evidence={"grants": []},
            )]
        except Exception as e:
            return [self._skip("Grants de PUBLIC sobre tablas de usuario", str(e))]

    def _check_pg_column_grants(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT grantee, table_schema, table_name, column_name, privilege_type "
                "FROM information_schema.column_privileges "
                "WHERE grantee NOT IN ('postgres', 'PUBLIC') "
                "AND table_schema NOT IN ('pg_catalog', 'information_schema') "
                "LIMIT 20"
            )
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Column-level grants en tablas de usuario",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"{len(rows)} grant(s) a nivel de columna encontrados",
                raw_evidence={"column_grants": rows},
            )]
        except Exception as e:
            return [self._skip("Column-level grants en tablas de usuario", str(e))]

    # ── MySQL ─────────────────────────────────────────────────────────────────

    def _check_mysql_current_user_privs(self) -> list[Finding]:
        try:
            rows = self.connector.execute("SHOW GRANTS FOR CURRENT_USER()")
            grants_text = " ".join(str(list(r.values())[0]) for r in rows).upper()
            has_all     = "ALL PRIVILEGES ON *.*" in grants_text
            has_super   = "SUPER" in grants_text
            has_grant   = "GRANT OPTION" in grants_text

            if has_all:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Usuario actual tiene ALL PRIVILEGES",
                    status=Status.FAIL,
                    severity=Severity.CRITICAL,
                    detail="El usuario actual tiene ALL PRIVILEGES ON *.* — acceso total",
                    recommendation=(
                        "Crear un usuario de auditoría con permisos mínimos. "
                        "Ver docs/SCANNERS_SPEC.md para los GRANTs recomendados."
                    ),
                    raw_evidence={"grants": [list(r.values())[0] for r in rows]},
                )]
            if has_super or has_grant:
                excess = []
                if has_super:
                    excess.append("SUPER")
                if has_grant:
                    excess.append("GRANT OPTION")
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Usuario actual tiene privilegios globales elevados",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=f"El usuario actual tiene: {', '.join(excess)}",
                    recommendation=(
                        "Revocar privilegios globales del usuario de auditoría. "
                        "REVOKE SUPER ON *.* FROM '<user>'@'<host>';"
                    ),
                    raw_evidence={"grants": [list(r.values())[0] for r in rows]},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Usuario actual tiene ALL PRIVILEGES",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="El usuario actual no tiene ALL PRIVILEGES ni SUPER",
                raw_evidence={"grants": [list(r.values())[0] for r in rows]},
            )]
        except Exception as e:
            return [self._skip("Usuario actual tiene ALL PRIVILEGES", str(e))]

    def _check_mysql_global_privs(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT user, host, Super_priv, Grant_priv, File_priv, Shutdown_priv "
                "FROM mysql.user "
                "WHERE (Super_priv = 'Y' OR Grant_priv = 'Y' OR File_priv = 'Y') "
                "AND user != 'root'"
            )
            if rows:
                users = [f"{r['user']}@{r['host']}" for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Usuarios no-root con privilegios globales peligrosos",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=(
                        f"{len(users)} usuario(s) no-root con SUPER/GRANT/FILE: "
                        f"{', '.join(users[:5])}"
                    ),
                    recommendation=(
                        "Revocar SUPER, GRANT OPTION y FILE de usuarios no administrativos."
                    ),
                    raw_evidence={"users": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Usuarios no-root con privilegios globales peligrosos",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Ningún usuario no-root tiene SUPER, GRANT o FILE",
                raw_evidence={"users": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios no-root con privilegios globales peligrosos", str(e))]

    def _check_mysql_wildcard_grants(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT user, host, Db, Grant_priv "
                "FROM mysql.db "
                "WHERE Db = '%' AND Grant_priv = 'Y'"
            )
            if rows:
                users = [f"{r['user']}@{r['host']}" for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTHZ,
                    check="Usuarios con GRANT sobre cualquier base de datos",
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    detail=(
                        f"{len(users)} usuario(s) con GRANT OPTION sobre DB='%': "
                        f"{', '.join(users)}"
                    ),
                    recommendation=(
                        "Revocar grants con comodín: "
                        "REVOKE GRANT OPTION ON *.* FROM '<user>'@'<host>';"
                    ),
                    raw_evidence={"wildcard_grants": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTHZ,
                check="Usuarios con GRANT sobre cualquier base de datos",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Ningún usuario tiene GRANT con comodín Db='%'",
                raw_evidence={"wildcard_grants": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios con GRANT sobre cualquier base de datos", str(e))]
