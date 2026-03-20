# src/dbsec/connectors/factory.py

from urllib.parse import urlparse

from .base import AbstractConnector

# ── Mapa lazy de scheme DSN → nombre de módulo + clase ───────────────────────
# El import del driver real ocurre solo al llamar from_dsn(), no al cargar el módulo.
_ENGINE_MODULE: dict[str, tuple[str, str]] = {
    "postgresql": (".postgres", "PostgreSQLConnector"),
    "postgres":   (".postgres", "PostgreSQLConnector"),
    "mysql":      (".mysql",    "MySQLConnector"),
}


def _get_engine_map() -> dict[str, type[AbstractConnector]]:
    """Resuelve el mapa de engines importando los módulos de driver bajo demanda."""
    import importlib
    result: dict[str, type[AbstractConnector]] = {}
    for scheme, (module_path, class_name) in _ENGINE_MODULE.items():
        mod = importlib.import_module(module_path, package=__package__)
        result[scheme] = getattr(mod, class_name)
    return result


class ConnectorFactory:
    """
    Fábrica que instancia el conector correcto a partir de un DSN.

    Uso:
        connector = ConnectorFactory.from_dsn("postgresql://user:pass@host/db")
        connector.connect()

    Para registrar un nuevo motor:
        1. Importar la clase del conector.
        2. Añadir la entrada en _ENGINE_MAP.
    """

    @staticmethod
    def from_dsn(dsn: str, timeout: int = 10) -> AbstractConnector:
        """
        Instancia el conector apropiado para el DSN dado.

        Args:
            dsn:     Connection string con formato <scheme>://user:pass@host:port/db
            timeout: Segundos máximos para establecer la conexión.

        Returns:
            Instancia de AbstractConnector lista para llamar connect().

        Raises:
            ValueError: Si el scheme del DSN no está en los motores soportados.
            ValueError: Si el DSN está vacío o malformado.
        """
        if not dsn or not dsn.strip():
            raise ValueError("El DSN no puede estar vacío.")

        try:
            scheme = urlparse(dsn.strip()).scheme.lower()
        except Exception as e:
            raise ValueError(f"DSN malformado: '{dsn}' — {e}") from e

        if not scheme:
            raise ValueError(
                f"DSN sin scheme: '{dsn}'. "
                f"Formato esperado: postgresql://user:pass@host:port/db"
            )

        # Validar scheme antes de intentar importar el driver
        if scheme not in _ENGINE_MODULE:
            supported = ", ".join(sorted(set(_ENGINE_MODULE.keys())))
            raise ValueError(
                f"Motor '{scheme}' no soportado. "
                f"Motores disponibles: {supported}"
            )

        # Importar el driver solo en este punto
        engine_map = _get_engine_map()
        cls = engine_map[scheme]
        return cls(dsn=dsn, timeout=timeout)

    @staticmethod
    def supported_engines() -> list[str]:
        """Retorna la lista de schemes soportados (sin duplicados)."""
        return sorted(set(_ENGINE_MODULE.keys()))
