# src/dbsec/main.py
#
# Entry point principal de DBSec CLI.
#
# Modos de uso:
#   dbsec                         → abre la TUI (Textual)
#   dbsec connect <DSN>           → abre la TUI ya conectado
#   dbsec audit <DSN> [opciones]  → modo headless CI/CD
#   dbsec --help                  → ayuda Typer

from __future__ import annotations

import sys
from typing import Annotated

import typer

from .cli.audit import audit as _audit_fn
from .config import get_config

# ── App raíz Typer ────────────────────────────────────────────────────────────
app = typer.Typer(
    name="dbsec",
    help=(
        "DBSec CLI — Auditoría de seguridad para PostgreSQL y MySQL.\n\n"
        "Sin argumentos: abre la TUI interactiva.\n"
        "Subcomando 'audit': modo headless para CI/CD."
    ),
    add_completion=False,
    invoke_without_command=True,
)

# Registrar el comando audit directamente (sin sub-typer para evitar anidamiento)
app.command(
    "audit",
    help="Ejecuta una auditoría de seguridad en modo headless.",
    context_settings={"allow_extra_args": False},
)(_audit_fn)


@app.callback(invoke_without_command=True)
def root_callback(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option("--version", "-v", help="Mostrar versión y salir.")
    ] = False,
) -> None:
    """
    Sin subcomando: lanza la TUI interactiva de Textual.
    Con --version: imprime la versión y sale.
    """
    if version:
        from . import __version__
        typer.echo(f"DBSec CLI v{__version__}")
        raise typer.Exit(0)

    # Si se invocó un subcomando (ej: dbsec audit ...), no lanzar la TUI
    if ctx.invoked_subcommand is not None:
        return

    _launch_tui()


@app.command("connect")
def connect_command(
    dsn: Annotated[str, typer.Argument(help="DSN de conexión para abrir la TUI ya conectado.")],
) -> None:
    """Abre la TUI interactiva con el DSN pre-cargado."""
    _launch_tui(initial_dsn=dsn)


# ── TUI launcher ─────────────────────────────────────────────────────────────

def _launch_tui(initial_dsn: str | None = None) -> None:
    """
    Importa y lanza DBSecApp (Textual).

    La importación es lazy para que el modo headless no cargue
    Textual ni sus dependencias cuando no es necesario.
    """
    try:
        from .tui.app import DBSecApp
    except ImportError as exc:
        typer.echo(
            f"ERROR: No se pudo importar la TUI. "
            f"Asegúrate de instalar dbsec-cli con: pip install dbsec-cli\n{exc}",
            err=True,
        )
        raise typer.Exit(1)

    cfg = get_config()
    app = DBSecApp()

    if initial_dsn:
        # Pre-cargar el DSN en el estado de la app antes de iniciarla
        app.current_dsn = initial_dsn

    # Aplicar tema desde la configuración
    app.dark = cfg.theme == "dark"

    app.run()


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    """Entry point registrado en pyproject.toml como `dbsec = "dbsec.main:main"`."""
    app()


if __name__ == "__main__":
    main()
