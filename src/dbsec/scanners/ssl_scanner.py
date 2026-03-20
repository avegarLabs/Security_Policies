# src/dbsec/scanners/ssl_scanner.py

from .base import AbstractScanner
from ..models.finding import Finding
from ..models.enums import Category, Severity, Status


class SSLScanner(AbstractScanner):
    """
    Verifica el cifrado TLS/SSL en tránsito.

    Permisos requeridos:
        PostgreSQL: SHOW ssl, SHOW ssl_min_protocol_version, SELECT pg_hba_file_rules
        MySQL:      SHOW VARIABLES, SHOW STATUS

    Checks:
        - SSL habilitado en el servidor
        - SSL/TLS requerido (no solo permitido)
        - Versión mínima de protocolo TLS
        - Certificado configurado (PG) / cipher activo (MySQL)
    """

    NAME              = "ssl"
    DISPLAY_NAME      = "SSL/TLS"
    DESCRIPTION       = "Verifica cifrado en tránsito (TLS/SSL)"
    SUPPORTED_ENGINES = ("postgresql", "mysql")

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        self._report_progress(0)

        if self._engine == "postgresql":
            findings += self._check_pg_ssl_enabled()
            self._report_progress(25)
            findings += self._check_pg_ssl_required()
            self._report_progress(50)
            findings += self._check_pg_tls_version()
            self._report_progress(75)
            findings += self._check_pg_ssl_cert()
        elif self._engine == "mysql":
            findings += self._check_mysql_ssl_enabled()
            self._report_progress(25)
            findings += self._check_mysql_secure_transport()
            self._report_progress(50)
            findings += self._check_mysql_tls_version()
            self._report_progress(75)
            findings += self._check_mysql_ssl_cipher()

        self._report_progress(100)
        return findings

    def _default_category(self) -> Category:
        return Category.SSL

    # ── PostgreSQL ────────────────────────────────────────────────────────────

    def _check_pg_ssl_enabled(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW ssl")
            value = (row.get("ssl") or "off").strip().lower() if row else "off"
            is_ok = value == "on"
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="SSL habilitado en el servidor",
                status=Status.PASS if is_ok else Status.FAIL,
                severity=Severity.INFO if is_ok else Severity.CRITICAL,
                detail=f"ssl = {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Habilitar SSL en postgresql.conf: ssl = on. "
                    "Requiere reinicio del servidor."
                ),
                raw_evidence=dict(row) if row else {"ssl": value},
            )]
        except Exception as e:
            return [self._skip("SSL habilitado en el servidor", str(e))]

    def _check_pg_ssl_required(self) -> list[Finding]:
        try:
            rows = self.connector.execute(
                "SELECT type, address, auth_method FROM pg_hba_file_rules WHERE type = 'host'"
            )
            has_insecure_host = len(rows) > 0
            detail = (
                f"{len(rows)} regla(s) 'host' sin SSL encontradas (sin cifrado garantizado)"
                if has_insecure_host else
                "Solo se usan reglas 'hostssl' — SSL obligatorio en todas las conexiones"
            )
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="SSL requerido en pg_hba.conf",
                status=Status.WARN if has_insecure_host else Status.PASS,
                severity=Severity.HIGH if has_insecure_host else Severity.INFO,
                detail=detail,
                recommendation=(
                    "" if not has_insecure_host else
                    "Reemplazar reglas 'host' por 'hostssl' en pg_hba.conf "
                    "para garantizar cifrado en todas las conexiones de red."
                ),
                raw_evidence={"insecure_host_rules": rows},
            )]
        except Exception as e:
            return [self._skip("SSL requerido en pg_hba.conf", str(e))]

    def _check_pg_tls_version(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW ssl_min_protocol_version")
            value = (row.get("ssl_min_protocol_version") or "").strip() if row else ""
            safe_versions = {"TLSv1.2", "TLSv1.3"}
            is_ok = value in safe_versions
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="Versión mínima de protocolo TLS",
                status=Status.PASS if is_ok else Status.FAIL,
                severity=Severity.INFO if is_ok else Severity.HIGH,
                detail=f"ssl_min_protocol_version = {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Configurar ssl_min_protocol_version = 'TLSv1.2' o 'TLSv1.3' "
                    "en postgresql.conf para deshabilitar protocolos obsoletos."
                ),
                raw_evidence=dict(row) if row else {"ssl_min_protocol_version": value},
            )]
        except Exception as e:
            return [self._skip("Versión mínima de protocolo TLS", str(e))]

    def _check_pg_ssl_cert(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW ssl_cert_file")
            value = (row.get("ssl_cert_file") or "").strip() if row else ""
            has_cert = bool(value)
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="Certificado SSL del servidor configurado",
                status=Status.PASS if has_cert else Status.WARN,
                severity=Severity.INFO if has_cert else Severity.MEDIUM,
                detail=f"ssl_cert_file = {value!r}",
                recommendation=(
                    "" if has_cert else
                    "Configurar ssl_cert_file en postgresql.conf con la ruta "
                    "al certificado del servidor."
                ),
                raw_evidence=dict(row) if row else {"ssl_cert_file": value},
            )]
        except Exception as e:
            return [self._skip("Certificado SSL del servidor configurado", str(e))]

    # ── MySQL ─────────────────────────────────────────────────────────────────

    def _check_mysql_ssl_enabled(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW VARIABLES LIKE 'have_ssl'")
            value = (row.get("Value") or "NO").strip().upper() if row else "NO"
            is_ok = value == "YES"
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="SSL habilitado en el servidor",
                status=Status.PASS if is_ok else Status.FAIL,
                severity=Severity.INFO if is_ok else Severity.CRITICAL,
                detail=f"have_ssl = {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Compilar MySQL con soporte SSL o habilitar have_ssl. "
                    "Configurar certificados en my.cnf: ssl-ca, ssl-cert, ssl-key."
                ),
                raw_evidence=dict(row) if row else {"have_ssl": value},
            )]
        except Exception as e:
            return [self._skip("SSL habilitado en el servidor", str(e))]

    def _check_mysql_secure_transport(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one(
                "SHOW VARIABLES LIKE 'require_secure_transport'"
            )
            value = (row.get("Value") or "OFF").strip().upper() if row else "OFF"
            is_ok = value == "ON"
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="Transporte seguro requerido",
                status=Status.PASS if is_ok else Status.WARN,
                severity=Severity.INFO if is_ok else Severity.HIGH,
                detail=f"require_secure_transport = {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Habilitar require_secure_transport = ON en my.cnf "
                    "para rechazar conexiones no cifradas."
                ),
                raw_evidence=dict(row) if row else {"require_secure_transport": value},
            )]
        except Exception as e:
            return [self._skip("Transporte seguro requerido", str(e))]

    def _check_mysql_tls_version(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW STATUS LIKE 'Ssl_version'")
            value = (row.get("Value") or "").strip() if row else ""
            safe_versions = {"TLSv1.2", "TLSv1.3"}
            if not value:
                return [Finding(
                    scanner=self.NAME,
                    category=Category.SSL,
                    check="Versión TLS activa",
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    detail="No hay conexión SSL activa (Ssl_version vacío)",
                    recommendation=(
                        "Conectarse con SSL habilitado para verificar la versión TLS activa."
                    ),
                    raw_evidence={"Ssl_version": value},
                )]
            is_ok = value in safe_versions
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="Versión TLS activa",
                status=Status.PASS if is_ok else Status.WARN,
                severity=Severity.INFO if is_ok else Severity.HIGH,
                detail=f"Ssl_version = {value!r}",
                recommendation=(
                    "" if is_ok else
                    "Configurar tls_version = 'TLSv1.2,TLSv1.3' en my.cnf "
                    "para deshabilitar TLS 1.0 y TLS 1.1."
                ),
                raw_evidence=dict(row) if row else {"Ssl_version": value},
            )]
        except Exception as e:
            return [self._skip("Versión TLS activa", str(e))]

    def _check_mysql_ssl_cipher(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("SHOW STATUS LIKE 'Ssl_cipher'")
            value = (row.get("Value") or "").strip() if row else ""
            return [Finding(
                scanner=self.NAME,
                category=Category.SSL,
                check="Cipher SSL activo",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"Ssl_cipher = {value!r}" if value else "Sin cipher SSL activo",
                recommendation="",
                raw_evidence=dict(row) if row else {"Ssl_cipher": value},
            )]
        except Exception as e:
            return [self._skip("Cipher SSL activo", str(e))]
