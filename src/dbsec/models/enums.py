# src/dbsec/models/enums.py

from enum import Enum


class Severity(str, Enum):
    """
    Nivel de severidad de un finding.

    La penalización sobre el score de 100 pts es:
        CRITICAL  → -25 pts
        HIGH      → -15 pts
        MEDIUM    →  -8 pts
        LOW       →  -3 pts
        INFO      →   0 pts
    """
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class Status(str, Enum):
    """
    Resultado de la evaluación de un check de seguridad.

        PASS → El check pasó correctamente.
        FAIL → Se detectó una configuración insegura.
        WARN → Configuración subóptima o con riesgo potencial.
        SKIP → Check no aplicable al motor, o sin permisos suficientes.
    """
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"


class Category(str, Enum):
    """
    Categoría funcional a la que pertenece un finding.

        SSL     → Cifrado en tránsito (TLS/SSL).
        AUTH    → Autenticación (contraseñas, métodos de auth).
        AUTHZ   → Autorización (privilegios, roles, RLS).
        AUDIT   → Logging y trazabilidad.
        CONFIG  → Configuración general del servidor.
        NETWORK → Restricciones de red y acceso por host.
    """
    SSL     = "ssl"
    AUTH    = "auth"
    AUTHZ   = "authz"
    AUDIT   = "audit"
    CONFIG  = "config"
    NETWORK = "network"


# ── Penalizaciones por severidad ────────────────────────────────────────────
# Usadas por AuditSummary.compute_score() para calcular el score final.

SEVERITY_SCORE_PENALTY: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH:     15,
    Severity.MEDIUM:    8,
    Severity.LOW:       3,
    Severity.INFO:      0,
}

# ── Constantes de presentación TUI ──────────────────────────────────────────
# Usadas por widgets de Textual para aplicar colores Rich y badges.

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "red",
    Severity.HIGH:     "dark_orange",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "bright_black",
}

STATUS_ICONS: dict[Status, tuple[str, str]] = {
    Status.PASS: ("✓", "green"),
    Status.FAIL: ("✗", "red"),
    Status.WARN: ("!", "yellow"),
    Status.SKIP: ("–", "bright_black"),
}
