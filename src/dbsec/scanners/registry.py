# src/dbsec/scanners/registry.py

from .base import AbstractScanner
from .ssl_scanner import SSLScanner
from .privilege_scanner import PrivilegeScanner
from .rls_scanner import RLSScanner
from .audit_scanner import AuditScanner
from .password_scanner import PasswordScanner
from .network_scanner import NetworkScanner

# ── Registro global de scanners ──────────────────────────────────────────────
# Para añadir un nuevo scanner:
#   1. Crear la clase en su propio archivo (ej: scanners/my_scanner.py)
#   2. Importarla aquí
#   3. Añadir la entrada al dict con su NAME como clave

SCANNER_REGISTRY: dict[str, type[AbstractScanner]] = {
    SSLScanner.NAME:       SSLScanner,
    PrivilegeScanner.NAME: PrivilegeScanner,
    RLSScanner.NAME:       RLSScanner,
    AuditScanner.NAME:     AuditScanner,
    PasswordScanner.NAME:  PasswordScanner,
    NetworkScanner.NAME:   NetworkScanner,
}

# Orden canónico de presentación en la TUI
SCANNER_DISPLAY_ORDER: list[str] = [
    "ssl",
    "privs",
    "rls",
    "audit",
    "password",
    "network",
]
