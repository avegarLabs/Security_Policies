# src/dbsec/cli/audit.py
#
# Modo headless (CI/CD) — sin TUI.
# Usa el mismo AuditOrchestrator que la TUI.
#
# Exit codes:
#   0  Sin findings en el nivel --fail-on
#   1  Findings encontrados en el nivel --fail-on
#   2  Error de conexión a la base de datos
#   3  DSN inválido o motor no soportado
#   4  Error de escritura del archivo de salida

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich import box

from ..orchestrator import AuditOrchestrator
from ..reporters.json_reporter import JSONReporter
from ..reporters.html_reporter import HTMLReporter
from ..models.enums import Severity, Status, SEVERITY_COLORS, STATUS_ICONS
from ..config import get_config

app = typer.Typer(
    name="audit",
    help="Auditoría de seguridad en modo headless (sin TUI). Ideal para CI/CD.",
    add_completion=False,
)

console     = Console()
err_console = Console(stderr=True)

# ── Mapeo de nivel de severidad → objetos Severity ──────────────────────────
_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high":     Severity.HIGH,
    "medium":   Severity.MEDIUM,
    "low":      Severity.LOW,
    "info":     Severity.INFO,
}

# ── Colores Rich para severidades ────────────────────────────────────────────
_RICH_SEV_COLOR: dict[str, str] = {
    "CRITICAL": "bold red",
    "HIGH":     "dark_orange",
    "MEDIUM":   "yellow",
    "LOW":      "cyan",
    "INFO":     "bright_black",
}

_RICH_STATUS_COLOR: dict[str, str] = {
    "PASS": "green",
    "FAIL": "bold red",
    "WARN": "yellow",
    "SKIP": "bright_black",
}


@app.command("run")
def audit(
    dsn: Annotated[str, typer.Argument(help="DSN de conexión. Ej: postgresql://user:pass@host/db")],

    scanners: Annotated[
        str | None,
        typer.Option("--scanners", "-s", help="Scanners a ejecutar (csv). Ej: ssl,privs,password")
    ] = None,

    format: Annotated[
        str,
        typer.Option("--format", "-f", help="Formato de salida: table|json|html")
    ] = "table",

    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Ruta de archivo de salida. Si se omite, stdout.")
    ] = None,

    fail_on: Annotated[
        str,
        typer.Option("--fail-on", help="Nivel de severidad que provoca exit code 1.")
    ] = "critical",

    no_ai: Annotated[
        bool,
        typer.Option("--no-ai", help="Desactivar recomendaciones IA.")
    ] = False,

    timeout: Annotated[
        int,
        typer.Option("--timeout", help="Timeout de conexión en segundos.")
    ] = 10,

    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Suprimir salida salvo errores y exit code.")
    ] = False,
) -> None:
    """
    Ejecuta una auditoría de seguridad en modo headless.

    Ejemplos:

    \b
      dbsec audit postgresql://user:pass@host/db
      dbsec audit mysql://user:pass@host/db --format json --output report.json
      dbsec audit postgresql://... --fail-on high --scanners ssl,privs
    """
    cfg = get_config()

    # Resolver parámetros con fallback a config
    effective_fail_on = fail_on or cfg.fail_on
    with_ai           = not no_ai and cfg.ai_recommendations
    scanner_list: list[str] | None = (
        [s.strip() for s in scanners.split(",") if s.strip()]
        if scanners else None
    )

    # Validar --fail-on
    if effective_fail_on not in _SEVERITY_MAP:
        err_console.print(
            f"[red]ERROR:[/] Nivel --fail-on inválido: {effective_fail_on!r}. "
            f"Valores válidos: {', '.join(_SEVERITY_MAP)}"
        )
        raise typer.Exit(3)

    # Validar --format
    format = format.lower()
    if format not in ("table", "json", "html"):
        err_console.print(
            f"[red]ERROR:[/] Formato inválido: {format!r}. Valores: table, json, html"
        )
        raise typer.Exit(3)

    if not quiet:
        console.print(f"[bold cyan]DBSec CLI[/] — Auditoría headless")
        console.print(f"DSN: [dim]{_mask_dsn(dsn)}[/]")
        console.print()

    # ── Ejecutar auditoría ────────────────────────────────────────────────────
    orchestrator = AuditOrchestrator()

    try:
        report = orchestrator.run(
            dsn              = dsn,
            scanner_names    = scanner_list,
            with_ai          = with_ai,
            progress_callback = None if quiet else _make_progress_cb(),
            timeout          = timeout,
            ai_model         = cfg.ai_model,
            ai_max_tokens    = cfg.ai_max_tokens,
        )
    except (ValueError, Exception) as exc:
        msg = str(exc)
        if "DSN" in msg or "motor" in msg.lower() or "scheme" in msg.lower():
            err_console.print(f"[red]ERROR:[/] DSN inválido — {msg}")
            raise typer.Exit(3)
        if "connect" in msg.lower() or "connection" in msg.lower():
            err_console.print(f"[red]ERROR:[/] No se pudo conectar — {msg}")
            raise typer.Exit(2)
        err_console.print(f"[red]ERROR:[/] {msg}")
        raise typer.Exit(2)

    # ── Renderizar salida ─────────────────────────────────────────────────────
    if not quiet:
        console.print()

    try:
        if format == "json":
            content = JSONReporter().to_string(report)
            _write_or_print(content, output, quiet)
        elif format == "html":
            content = HTMLReporter().to_string(report)
            _write_or_print(content, output, quiet)
        else:
            # Tabla en terminal (Rich)
            if not quiet or output:
                _print_table(report, output, quiet)
    except IOError as exc:
        err_console.print(f"[red]ERROR:[/] No se pudo escribir el archivo — {exc}")
        raise typer.Exit(4)

    # ── Summary ───────────────────────────────────────────────────────────────
    if not quiet:
        _print_summary(report)

    # ── Recomendaciones IA ────────────────────────────────────────────────────
    if not quiet and report.ai_recommendations:
        console.print()
        console.print("[bold yellow]Recomendaciones IA:[/]")
        console.print(report.ai_recommendations)

    # ── Exit code ─────────────────────────────────────────────────────────────
    threshold = _SEVERITY_MAP[effective_fail_on]
    fail_severities = _severities_at_or_above(threshold)
    has_failures = any(
        f.status in (Status.FAIL, Status.WARN) and f.severity in fail_severities
        for f in report.findings
    )
    if has_failures:
        if not quiet:
            console.print(
                f"\n[bold red]FAIL:[/] Se encontraron findings en nivel "
                f"[bold]{effective_fail_on.upper()}[/] o superior. Exit code 1."
            )
        raise typer.Exit(1)

    if not quiet:
        console.print(f"\n[bold green]PASS:[/] Sin findings en nivel {effective_fail_on.upper()}+.")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_progress_cb():
    """Crea un callback de progreso que imprime en la consola."""
    last: list[str] = [""]
    def cb(name: str, pct: int) -> None:
        if name != last[0]:
            console.print(f"  [dim]→[/] {name}...", end="\r")
            last[0] = name
        if pct >= 100:
            console.print(f"  [green]✓[/] {name:<30} [dim]100%[/]")
    return cb


def _write_or_print(content: str, output: Path | None, quiet: bool) -> None:
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(content, encoding="utf-8")
        if not quiet:
            console.print(f"Reporte guardado en: [bold]{output}[/]")
    else:
        print(content)


def _print_table(report, output: Path | None, quiet: bool) -> None:
    table = Table(
        box=box.SIMPLE_HEAVY,
        show_header=True,
        header_style="bold",
        show_lines=False,
    )
    table.add_column("Status",   style="", width=6,  no_wrap=True)
    table.add_column("Severity", style="", width=10, no_wrap=True)
    table.add_column("Scanner",  style="dim", width=10, no_wrap=True)
    table.add_column("Check",    style="", min_width=30)
    table.add_column("Detalle",  style="dim", min_width=40)

    for f in report.findings:
        icon, _ = STATUS_ICONS.get(f.status, ("?", "white"))
        status_style  = _RICH_STATUS_COLOR.get(f.status.value, "white")
        sev_style     = _RICH_SEV_COLOR.get(f.severity.value, "white")
        table.add_row(
            f"[{status_style}]{icon} {f.status.value}[/]",
            f"[{sev_style}]{f.severity.value}[/]",
            f.scanner,
            f.check,
            f.detail[:80] + ("…" if len(f.detail) > 80 else ""),
        )

    if output:
        # Escribir como texto plano al archivo
        from io import StringIO
        from rich.console import Console as RichConsole
        buf = StringIO()
        c   = RichConsole(file=buf, highlight=False, no_color=True, width=120)
        c.print(table)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(buf.getvalue(), encoding="utf-8")
        if not quiet:
            console.print(f"Reporte guardado en: [bold]{output}[/]")
    else:
        console.print(table)


def _print_summary(report) -> None:
    s = report.summary
    console.print(
        f"\nScore: [bold]{s.score}/100[/]  "
        f"[red]CRITICAL={s.critical}[/]  "
        f"[dark_orange]HIGH={s.high}[/]  "
        f"[yellow]MEDIUM={s.medium}[/]  "
        f"[cyan]LOW={s.low}[/]  "
        f"[green]PASS={s.pass_count}[/]  "
        f"[bright_black]SKIP={s.skip_count}[/]"
    )
    console.print(
        f"Motor: {report.meta.engine} {report.meta.version}  "
        f"Duración: {report.meta.scan_duration_ms} ms"
    )


def _severities_at_or_above(threshold: Severity) -> set[Severity]:
    """Retorna el conjunto de severidades iguales o superiores al umbral."""
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    idx   = order.index(threshold)
    return set(order[idx:])


def _mask_dsn(dsn: str) -> str:
    from urllib.parse import urlparse, urlunparse
    try:
        parsed = urlparse(dsn)
        if parsed.password:
            masked = parsed._replace(
                netloc=f"{parsed.username}:***@{parsed.hostname}"
                       + (f":{parsed.port}" if parsed.port else "")
            )
            return urlunparse(masked)
        return dsn
    except Exception:
        return dsn
