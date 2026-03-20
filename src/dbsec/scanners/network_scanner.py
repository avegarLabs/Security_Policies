# src/dbsec/scanners/network_scanner.py

from .base import AbstractScanner
from ..models.finding import Finding
from ..models.enums import Category, Severity, Status


class NetworkScanner(AbstractScanner):
    """
    Verifica restricciones de red y configuración de acceso por host.

    Permisos requeridos:
        PostgreSQL: SHOW listen_addresses, SELECT pg_hba_file_rules,
                    SELECT pg_stat_activity, SELECT pg_roles
        MySQL:      SHOW VARIABLES, SELECT mysql.user

    Checks:
        - listen_addresses (PG) / bind_address (MySQL)
        - Reglas pg_hba sin restricción de IP (PG) / usuarios con host='%' (MySQL)
        - Conexiones activas y su origen (informativo)
        - Roles sin límite de conexiones (PG) / usuarios externos sin contraseña (MySQL)
    """

    NAME              = "network"
    DISPLAY_NAME      = "Red / Acceso"
    DESCRIPTION       = "Verifica restricciones de red y acceso por host"
    SUPPORTED_ENGINES = ("postgresql", "mysql")

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        self._report_progress(0)

        if self._engine == "postgresql":
            findings += self._check_pg_listen_addresses()
            self._report_progress(20)
            findings += self._check_pg_open_hba_rules()
            self._report_progress(40)
            findings += self._check_pg_active_connections()
            self._report_progress(60)
            findings += self._check_pg_connection_limits()
        elif self._engine == "mysql":
            findings += self._check_mysql_bind_address()
            self._report_progress(25)
            findings += self._check_mysql_wildcard_users()
            self._report_progress(50)
            findings += self._check_mysql_port()
            self._report_progress(75)
            findings += self._check_mysql_external_no_password()

        self._report_progress(100)
        return findings

    def _default_category(self) -> Category:
        return Category.NETWORK

    # ── PostgreSQL ────────────────────────────────────────────────────────────

    def _check_pg_listen_addresses(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW listen_addresses")
            value = (row.get("listen_addresses") or "").strip().lower() if row else ""
            is_open = value in ("*", "0.0.0.0", "::")
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="listen_addresses escucha en todas las interfaces",
                status=Status.WARN if is_open else Status.PASS,
                severity=Severity.HIGH if is_open else Severity.INFO,
                detail=f"listen_addresses = {value!r}",
                recommendation=(
                    "" if not is_open else
                    "Restringir listen_addresses a la IP específica del servidor: "
                    "listen_addresses = '10.0.0.5' en postgresql.conf."
                ),
                raw_evidence=dict(row) if row else {"listen_addresses": value},
            )]
        except Exception as e:
            return [self._skip("listen_addresses escucha en todas las interfaces", str(e))]

    def _check_pg_open_hba_rules(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT type, database, user_name, address, auth_method "
                "FROM pg_hba_file_rules "
                "WHERE address IN ('0.0.0.0/0', '::/0', 'all') "
                "  AND type IN ('host', 'hostssl')"
            )
            if rows:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.NETWORK,
                    check="Reglas pg_hba con acceso de red abierto",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail=(
                        f"{len(rows)} regla(s) pg_hba con address='all' o CIDR abierto "
                        f"(permiten acceso desde cualquier IP)"
                    ),
                    recommendation=(
                        "Restringir las reglas pg_hba a rangos de IP específicos: "
                        "host all all 10.0.0.0/24 scram-sha-256"
                    ),
                    raw_evidence={"open_hba_rules": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="Reglas pg_hba con acceso de red abierto",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Sin reglas pg_hba con CIDR abierto (0.0.0.0/0 o 'all')",
                raw_evidence={"open_hba_rules": []},
            )]
        except Exception as e:
            return [self._skip("Reglas pg_hba con acceso de red abierto", str(e))]

    def _check_pg_active_connections(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT client_addr, count(*) AS connections "
                "FROM pg_stat_activity "
                "WHERE client_addr IS NOT NULL "
                "GROUP BY client_addr "
                "ORDER BY connections DESC"
            )
            total = sum(int(r.get("connections", 0)) for r in rows)
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="Conexiones activas por origen (referencia)",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=(
                    f"{total} conexión(es) activa(s) desde {len(rows)} IP(s) distintas"
                ),
                raw_evidence={"active_connections": rows[:20]},
            )]
        except Exception as e:
            return [self._skip("Conexiones activas por origen (referencia)", str(e))]

    def _check_pg_connection_limits(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT rolname, rolconnlimit "
                "FROM pg_roles "
                "WHERE rolconnlimit = -1 AND rolcanlogin = true"
            )
            names = [r["rolname"] for r in rows]
            if names:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.NETWORK,
                    check="Roles sin límite de conexiones",
                    status=Status.WARN,
                    severity=Severity.LOW,
                    detail=(
                        f"{len(names)} rol(es) con límite ilimitado (rolconnlimit=-1): "
                        f"{', '.join(names[:10])}"
                    ),
                    recommendation=(
                        "Establecer límites de conexión: "
                        "ALTER ROLE <role> CONNECTION LIMIT <n>;"
                    ),
                    raw_evidence={"unlimited_roles": rows[:20]},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="Roles sin límite de conexiones",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Todos los roles con login tienen límite de conexiones definido",
                raw_evidence={"unlimited_roles": []},
            )]
        except Exception as e:
            return [self._skip("Roles sin límite de conexiones", str(e))]

    # ── MySQL ─────────────────────────────────────────────────────────────────

    def _check_mysql_bind_address(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW VARIABLES LIKE 'bind_address'")
            value = (row.get("Value") or "").strip() if row else ""
            is_open = value in ("0.0.0.0", "::", "*", "")
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="bind_address escucha en todas las interfaces",
                status=Status.WARN if is_open else Status.PASS,
                severity=Severity.HIGH if is_open else Severity.INFO,
                detail=f"bind_address = {value!r}",
                recommendation=(
                    "" if not is_open else
                    "Configurar bind_address = '127.0.0.1' o la IP interna del servidor "
                    "en my.cnf para no exponer MySQL al exterior."
                ),
                raw_evidence=dict(row) if row else {"bind_address": value},
            )]
        except Exception as e:
            return [self._skip("bind_address escucha en todas las interfaces", str(e))]

    def _check_mysql_wildcard_users(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT user, host FROM mysql.user WHERE host = '%'"
            )
            if rows:
                users = [f"{r['user']}@{r['host']}" for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.NETWORK,
                    check="Usuarios con host comodín ('%')",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    detail=(
                        f"{len(users)} usuario(s) accesibles desde cualquier IP (host='%'): "
                        f"{', '.join(users[:10])}"
                    ),
                    recommendation=(
                        "Reemplazar host='%' por rangos de IP específicos: "
                        "RENAME USER '<user>'@'%' TO '<user>'@'10.0.0.0/255.255.0.0';"
                    ),
                    raw_evidence={"wildcard_users": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="Usuarios con host comodín ('%')",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Ningún usuario tiene host='%' (acceso desde cualquier IP)",
                raw_evidence={"wildcard_users": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios con host comodín ('%')", str(e))]

    def _check_mysql_port(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW VARIABLES LIKE 'port'")
            value = (row.get("Value") or "3306").strip() if row else "3306"
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="Puerto de escucha MySQL (referencia)",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"Puerto MySQL: {value}",
                raw_evidence=dict(row) if row else {"port": value},
            )]
        except Exception as e:
            return [self._skip("Puerto de escucha MySQL (referencia)", str(e))]

    def _check_mysql_external_no_password(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT user, host "
                "FROM mysql.user "
                "WHERE host NOT IN ('localhost', '127.0.0.1') "
                "  AND authentication_string = ''"
            )
            if rows:
                users = [f"{r['user']}@{r['host']}" for r in rows]
                return [Finding(
                    scanner=self.NAME,
                    category=Category.NETWORK,
                    check="Usuarios externos sin contraseña",
                    status=Status.FAIL,
                    severity=Severity.CRITICAL,
                    detail=(
                        f"{len(users)} usuario(s) accesibles externamente sin contraseña: "
                        f"{', '.join(users)}"
                    ),
                    recommendation=(
                        "Asignar contraseña o deshabilitar inmediatamente: "
                        "ALTER USER '<user>'@'<host>' IDENTIFIED BY '<password>';"
                    ),
                    raw_evidence={"external_no_password": rows},
                )]
            return [Finding(
                scanner=self.NAME,
                category=Category.NETWORK,
                check="Usuarios externos sin contraseña",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Ningún usuario externo tiene contraseña vacía",
                raw_evidence={"external_no_password": []},
            )]
        except Exception as e:
            return [self._skip("Usuarios externos sin contraseña", str(e))]
