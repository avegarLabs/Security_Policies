# src/dbsec/config.py

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# tomllib es stdlib a partir de Python 3.11; en 3.10 usar tomli como fallback
if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomllib  # type: ignore[no-redef]
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ImportError:
            tomllib = None  # type: ignore[assignment]

import tomli_w


# ── Rutas de configuración ────────────────────────────────────────────────────

CONFIG_DIR  = Path.home() / ".dbsec"
CONFIG_FILE = CONFIG_DIR / "config.toml"
HISTORY_DIR = CONFIG_DIR / "history"

# ── Valores por defecto ───────────────────────────────────────────────────────

_DEFAULTS: dict[str, Any] = {
    "defaults": {
        "theme":               "dark",
        "fail_on":             "critical",
        "ai_recommendations":  True,
        "timeout":             10,
    },
    "tui": {
        "refresh_rate":        8,
        "show_raw_evidence":   False,
    },
    "ai": {
        "model":               "claude-opus-4-6",
        "max_tokens":          1024,
    },
    "profiles": {},
}


class DBSecConfig:
    """
    Gestión de la configuración de DBSec CLI.

    Lee de ~/.dbsec/config.toml y expone los valores con fallback a los defaults.
    Permite guardar perfiles de conexión con contraseña enmascarada.
    """

    def __init__(self) -> None:
        self._data: dict[str, Any] = {}
        self._load()

    # ── Carga y persistencia ──────────────────────────────────────────────────

    def _load(self) -> None:
        """Carga la configuración desde disco, o usa defaults si no existe."""
        if CONFIG_FILE.exists() and tomllib is not None:
            try:
                with open(CONFIG_FILE, "rb") as f:
                    self._data = tomllib.load(f)
            except Exception:
                self._data = {}
        # Aplicar defaults para claves faltantes
        for section, values in _DEFAULTS.items():
            if section not in self._data:
                self._data[section] = {}
            for key, default in values.items():
                self._data[section].setdefault(key, default)

    def save(self) -> None:
        """Persiste la configuración actual en disco."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        HISTORY_DIR.mkdir(parents=True, exist_ok=True)
        with open(CONFIG_FILE, "wb") as f:
            tomli_w.dump(self._data, f)

    # ── Accesores de sección ──────────────────────────────────────────────────

    @property
    def theme(self) -> str:
        return str(self._data["defaults"].get("theme", "dark"))

    @property
    def fail_on(self) -> str:
        return str(self._data["defaults"].get("fail_on", "critical"))

    @property
    def ai_recommendations(self) -> bool:
        return bool(self._data["defaults"].get("ai_recommendations", True))

    @property
    def timeout(self) -> int:
        return int(self._data["defaults"].get("timeout", 10))

    @property
    def ai_model(self) -> str:
        return str(self._data["ai"].get("model", "claude-opus-4-6"))

    @property
    def ai_max_tokens(self) -> int:
        return int(self._data["ai"].get("max_tokens", 1024))

    @property
    def tui_refresh_rate(self) -> int:
        return int(self._data["tui"].get("refresh_rate", 8))

    @property
    def show_raw_evidence(self) -> bool:
        return bool(self._data["tui"].get("show_raw_evidence", False))

    # ── Perfiles de conexión ──────────────────────────────────────────────────

    def list_profiles(self) -> list[str]:
        """Retorna los nombres de todos los perfiles guardados."""
        return list(self._data.get("profiles", {}).keys())

    def get_profile_dsn(self, name: str) -> str | None:
        """Retorna el DSN del perfil indicado, o None si no existe."""
        profiles = self._data.get("profiles", {})
        entry = profiles.get(name)
        if entry and isinstance(entry, dict):
            return entry.get("dsn")
        return None

    def save_profile(self, name: str, dsn: str) -> None:
        """
        Guarda un perfil de conexión con la contraseña enmascarada.

        El DSN se almacena con la contraseña reemplazada por '***'
        para que el archivo de configuración no tenga credenciales en texto plano.
        """
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(dsn)
        if parsed.password:
            masked = parsed._replace(
                netloc=f"{parsed.username}:***@{parsed.hostname}"
                       + (f":{parsed.port}" if parsed.port else "")
            )
            dsn_to_store = urlunparse(masked)
        else:
            dsn_to_store = dsn

        if "profiles" not in self._data:
            self._data["profiles"] = {}
        self._data["profiles"][name] = {"dsn": dsn_to_store}
        self.save()

    def delete_profile(self, name: str) -> None:
        """Elimina un perfil guardado."""
        self._data.get("profiles", {}).pop(name, None)
        self.save()

    # ── Variables de entorno ──────────────────────────────────────────────────

    @staticmethod
    def anthropic_api_key() -> str | None:
        """Retorna la API key de Anthropic desde el entorno."""
        return os.environ.get("ANTHROPIC_API_KEY")

    @staticmethod
    def default_dsn() -> str | None:
        """Retorna el DSN por defecto desde el entorno."""
        return os.environ.get("DBSEC_DEFAULT_DSN")


# ── Instancia global de la configuración ──────────────────────────────────────

_config: DBSecConfig | None = None


def get_config() -> DBSecConfig:
    """Retorna la instancia global de configuración (singleton)."""
    global _config
    if _config is None:
        _config = DBSecConfig()
    return _config
