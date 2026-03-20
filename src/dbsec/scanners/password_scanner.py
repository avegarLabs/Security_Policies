# src/dbsec/scanners/password_scanner.py

from .base import AbstractScanner
from ..models.finding import Finding
from ..models.enums import Category, Severity, Status


class PasswordScanner(AbstractScanner):
    """
    Verifica la política de contraseñas y métodos de autenticación.

    Permisos requeridos:
        PostgreSQL: SHOW password_encryption, SELECT pg_user, pg_hba_file_rules
        MySQL:      SHOW VARIABLES, SELECT mysql.user

    Checks:
        - Método de cifrado de contraseñas (scram-sha-256 vs md5)
        - Usuarios con contraseñas expiradas
        - Usuarios sin política de expiración
        - Reglas de autenticación md5/trust en pg_hba (PG)
        - Plugin validate_password activo (MySQL)
        - Plugin de autenticación por defecto (MySQL)
        - Usuarios con contraseña vacía (MySQL)
    """

    NAME              = "password"
    DISPLAY_NAME      = "Contraseñas"
    DESCRIPTION       = "Verifica política y cifrado de contraseñas"
    SUPPORTED_ENGINES = ("postgresql", "mysql")

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        self._report_progress(0)

        if self._engine == "postgresql":
            findings += self._check_pg_password_encryption()
            self._report_progress(20)
            findings += self._check_pg_expired_passwords()
            self._report_progress(40)
            findings += self._check_pg_no_expiration()
            self._report_progress(60)
            findings += self._check_pg_hba_auth_methods()
        elif self._engine == "mysql":
            findings += self._check_mysql_validate_password()
            self._report_progress(20)
            findings += self._check_mysql_password_policy()
            self._report_progress(40)
            findings += self._check_mysql_password_length()
            self._report_progress(55)
            findings += self._check_mysql_default_auth_plugin()
            self._report_progress(70)
            findings += self._check_mysql_expired_passwords()
            self._report_progress(85)
            findings += self._check_mysql_empty_passwords()

        self._report_progress(100)
        return findings

    def _default_category(self) -> Category:
        return Category.AUTH

    # ── PostgreSQL ────────────────────────────────────────────────────────────

    def _check_pg_password_encryption(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW password_encryption")
            value = (row.get("password_encryption") or "").strip().lower() if row else ""
            is_ok = value == "scram-sha-256"
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Cifrado de contraseñas: scram-sha-256",
                status=Status.PASS if is_ok else Status.FAIL,
                severity=Severity.INFO if is_ok else Severity.HIGH,
                detail=f"password_encryption = {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Configurar password_encryption = 'scram-sha-256' en postgresql.conf. "
                    "Actualizar pg_hba.conf y cambiar contraseñas de usuarios existentes."
                ),
                raw_evidence=dict(row) if row else {"password_encryption": value},
            )]
        except Exception as e:
            return [self._skip("Cifrado de contraseñas: scram-sha-256", str(e))]

    def _check_pg_expired_passwords(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT usename, valuntil "
                "FROM pg_user "
                "WHERE valuntil < NOW() AND valuntil IS NOT NULL"
            )
            if rows:
                users = [r["usename"] for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Usuarios con contraseñas expiradas",
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    detail=f"{len(users)} usuario(s) con contraseña expirada: {', '.join(users)}",
                    recommendation=(
                        "Actualizar las contraseñas expiradas: "
                        "ALTER USER <user> WITH PASSWORD '<new_password>' VALID UNTIL '<date>';"
                    ),
                    raw_evidence={"expired_users": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Usuarios con contraseñas expiradas",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Ningún usuario tiene contraseña expirada",
                raw_evidence={"expired_users": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios con contraseñas expiradas", str(e))]

    def _check_pg_no_expiration(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT usename, valuntil "
                "FROM pg_user "
                "WHERE valuntil IS NULL AND usename != 'postgres'"
            )
            if rows:
                users = [r["usename"] for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Usuarios sin política de expiración",
                    status=Status.WARN,
                    severity=Severity.LOW,
                    detail=(
                        f"{len(users)} usuario(s) sin fecha de expiración de contraseña: "
                        f"{', '.join(users[:10])}"
                    ),
                    recommendation=(
                        "Establecer fecha de expiración: "
                        "ALTER USER <user> VALID UNTIL '<date>';"
                    ),
                    raw_evidence={"no_expiration_users": rows[:20]},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Usuarios sin política de expiración",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Todos los usuarios no-postgres tienen política de expiración",
                raw_evidence={"no_expiration_users": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios sin política de expiración", str(e))]

    def _check_pg_hba_auth_methods(self) -> list[Finding]:
        try:
            # Detectar trust (sin contraseña) — crítico
            trust_rows = self.connector.execute(
                "SELECT type, address, auth_method "
                "FROM pg_hba_file_rules "
                "WHERE auth_method = 'trust'"
            )
            # Detectar md5 (weak hash) — warning
            md5_rows = self.connector.execute(
                "SELECT type, address, auth_method "
                "FROM pg_hba_file_rules "
                "WHERE auth_method = 'md5'"
            )
            findings: list[Finding] = []
            if trust_rows:
                findings.append(Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Autenticación 'trust' en pg_hba.conf",
                    status=Status.FAIL,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"{len(trust_rows)} regla(s) con auth_method='trust' "
                        f"(sin contraseña requerida)"
                    ),
                    recommendation=(
                        "Eliminar todas las reglas 'trust' en pg_hba.conf. "
                        "Usar 'scram-sha-256' o 'cert' para autenticación."
                    ),
                    raw_evidence={"trust_rules": trust_rows},
                ))
            if md5_rows:
                findings.append(Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Autenticación 'md5' en pg_hba.conf",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=(
                        f"{len(md5_rows)} regla(s) con auth_method='md5' "
                        f"(hash débil, vulnerable a rainbow tables)"
                    ),
                    recommendation=(
                        "Reemplazar 'md5' por 'scram-sha-256' en pg_hba.conf "
                        "y cambiar password_encryption a 'scram-sha-256'."
                    ),
                    raw_evidence={"md5_rules": md5_rows},
                ))
            if not findings:
                findings.append(Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Métodos de autenticación en pg_hba.conf",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="Sin reglas 'trust' ni 'md5' en pg_hba.conf",
                    raw_evidence={"trust_rules": [], "md5_rules": []},
                ))
            return findings
        except Exception as e:
            return [self._skip("Métodos de autenticación en pg_hba.conf", str(e))]

    # ── MySQL ─────────────────────────────────────────────────────────────────

    def _check_mysql_validate_password(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SHOW VARIABLES LIKE 'validate_password%'"
            )
            if not rows:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Plugin validate_password activo",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    detail="Plugin validate_password no está activo (ninguna variable encontrada)",
                    recommendation=(
                        "Instalar el plugin: INSTALL COMPONENT 'file://component_validate_password'; "
                        "(MySQL 8+) o INSTALL PLUGIN validate_password SONAME 'validate_password.so';"
                    ),
                    raw_evidence={"validate_password_vars": []},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Plugin validate_password activo",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"Plugin validate_password activo con {len(rows)} variable(s)",
                raw_evidence={"validate_password_vars": rows},
            )]
        except Exception as e:
            return [self._skip("Plugin validate_password activo", str(e))]

    def _check_mysql_password_policy(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one(
                "SHOW VARIABLES LIKE 'validate_password.policy'"
            )
            if not row:
                return [self._skip(
                    "Nivel de política de contraseñas",
                    "validate_password.policy no disponible (plugin inactivo)"
                )]
            value = (row.get("Value") or "LOW").strip().upper()
            is_ok = value in ("MEDIUM", "STRONG")
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Nivel de política de contraseñas",
                status=Status.PASS if is_ok else Status.WARN,
                severity=Severity.INFO if is_ok else Severity.MEDIUM,
                detail=f"validate_password.policy = {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Configurar validate_password.policy = MEDIUM o STRONG en my.cnf."
                ),
                raw_evidence=dict(row),
            )]
        except Exception as e:
            return [self._skip("Nivel de política de contraseñas", str(e))]

    def _check_mysql_password_length(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one(
                "SHOW VARIABLES LIKE 'validate_password.length'"
            )
            if not row:
                return [self._skip(
                    "Longitud mínima de contraseña",
                    "validate_password.length no disponible"
                )]
            try:
                length = int(row.get("Value") or 0)
            except (ValueError, TypeError):
                length = 0
            is_ok = length >= 12
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Longitud mínima de contraseña",
                status=Status.PASS if is_ok else Status.WARN,
                severity=Severity.INFO if is_ok else Severity.LOW,
                detail=f"validate_password.length = {length} (recomendado: >= 12)",
                recommendation=(
                    "" if is_ok else
                    "Aumentar validate_password.length = 12 en my.cnf."
                ),
                raw_evidence=dict(row),
            )]
        except Exception as e:
            return [self._skip("Longitud mínima de contraseña", str(e))]

    def _check_mysql_default_auth_plugin(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one(
                "SHOW VARIABLES LIKE 'default_authentication_plugin'"
            )
            # MySQL 8.0.27+ usa authentication_policy en su lugar
            if not row:
                row = self.connector.fetch_one(
                    "SHOW VARIABLES LIKE 'authentication_policy'"
                )
            if not row:
                return [self._skip(
                    "Plugin de autenticación por defecto",
                    "Variable no disponible en este motor"
                )]
            value = (row.get("Value") or "").strip().lower()
            is_ok = "mysql_native_password" not in value
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Plugin de autenticación por defecto",
                status=Status.PASS if is_ok else Status.FAIL,
                severity=Severity.INFO if is_ok else Severity.HIGH,
                detail=f"Plugin por defecto: {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Cambiar a 'caching_sha2_password' (MySQL 8+): "
                    "SET GLOBAL default_authentication_plugin = 'caching_sha2_password';"
                ),
                raw_evidence=dict(row),
            )]
        except Exception as e:
            return [self._skip("Plugin de autenticación por defecto", str(e))]

    def _check_mysql_expired_passwords(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT user, host, password_expired "
                "FROM mysql.user "
                "WHERE password_expired = 'Y'"
            )
            if rows:
                users = [f"{r['user']}@{r['host']}" for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Usuarios con contraseñas expiradas",
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    detail=f"{len(users)} usuario(s) con contraseña expirada: {', '.join(users)}",
                    recommendation=(
                        "Actualizar contraseñas expiradas: "
                        "ALTER USER '<user>'@'<host>' IDENTIFIED BY '<new_password>';"
                    ),
                    raw_evidence={"expired_users": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Usuarios con contraseñas expiradas",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Ningún usuario tiene contraseña expirada",
                raw_evidence={"expired_users": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios con contraseñas expiradas", str(e))]

    def _check_mysql_empty_passwords(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT user, host "
                "FROM mysql.user "
                "WHERE authentication_string = ''"
            )
            if rows:
                users = [f"{r['user']}@{r['host']}" for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.AUTH,
                    check="Usuarios sin contraseña",
                    status=Status.FAIL,
                    severity=Severity.CRITICAL,
                    detail=f"{len(users)} usuario(s) sin contraseña: {', '.join(users)}",
                    recommendation=(
                        "Asignar contraseña inmediatamente o deshabilitar la cuenta: "
                        "ALTER USER '<user>'@'<host>' IDENTIFIED BY '<password>'; "
                        "o bien: ALTER USER '<user>'@'<host>' ACCOUNT LOCK;"
                    ),
                    raw_evidence={"empty_password_users": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.AUTH,
                check="Usuarios sin contraseña",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Ningún usuario tiene authentication_string vacío",
                raw_evidence={"empty_password_users": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios sin contraseña", str(e))]
