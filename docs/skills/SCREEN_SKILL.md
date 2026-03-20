---
name: screen
description: >
  Usar cuando se necesita implementar una nueva Screen de Textual para DBSec CLI.
  Aplica para: nueva pantalla de navegación, modal de detalle, pantalla de
  configuración, cualquier `push_screen()` o `switch_screen()`. También aplica
  cuando se modifica el layout de una screen existente.
  Trigger phrases: "nueva pantalla", "nueva screen", "modal", "push_screen",
  "switch_screen", "layout de X pantalla".
---

# SKILL: Implementar una Screen de Textual

## Tipos de Screen en DBSec CLI

| Tipo           | Cuándo usar                                  | Ejemplo              |
|----------------|----------------------------------------------|----------------------|
| **Full screen** | Pantalla completa de navegación             | MainScreen, HistoryScreen |
| **Modal**      | Overlay sobre la pantalla actual             | DetailScreen, ExportScreen |
| **Wizard**     | Flujo de pasos (push screen por paso)        | ConnectWizardScreen  |

---

## Plantilla: Full Screen

```python
# src/dbsec/tui/screens/{nombre}.py

from textual.app import ComposeResult
from textual.screen import Screen
from textual.binding import Binding
from textual.widgets import Header, Footer, Label
from textual.containers import Horizontal, Vertical, ScrollableContainer


class {Nombre}Screen(Screen):
    """
    {Descripción de la pantalla en una línea}.

    Accesible desde: {cómo se llega aquí — tecla, mensaje, acción}
    Retorna: {qué retorna al dismiss(), o None si no retorna datos}
    """

    # CSS de esta pantalla (complementa dbsec.tcss)
    CSS = """
    {Nombre}Screen {
        layout: vertical;
    }

    #{id-panel-principal} {
        height: 1fr;
        border: solid $primary-background-lighten-2;
        margin: 1;
    }
    """

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Volver", show=True),
        # Agregar bindings específicos de esta pantalla
    ]

    # ── Constructor ────────────────────────────────────────────────
    def __init__(self, {params_necesarios}, **kwargs) -> None:
        super().__init__(**kwargs)
        self.{param} = {param}

    # ── Compose ────────────────────────────────────────────────────
    def compose(self) -> ComposeResult:
        yield Header()
        # Layout principal aquí
        with Vertical(id="{id-panel-principal}"):
            yield Label("Contenido de la pantalla")
        yield Footer()

    # ── Ciclo de vida ──────────────────────────────────────────────
    def on_mount(self) -> None:
        """
        Llamado una vez al montar.
        Inicializar estado y lanzar workers de carga inicial aquí.
        """
        self.title = "{Título visible en el Header}"
        self.sub_title = "{Subtítulo}"

    # ── Handlers de Messages de widgets hijos ─────────────────────
    def on_{widget_class_snake}_{message_class_snake}(
        self, event: {WidgetClass}.{MessageClass}
    ) -> None:
        """Handler del Message del widget hijo."""
        ...

    # ── Workers ────────────────────────────────────────────────────
    def on_worker_state_changed(self, event) -> None:
        if event.worker.name != "{worker-name}":
            return
        if event.worker.is_finished:
            self._handle_result(event.worker.result)

    def _handle_result(self, result) -> None:
        ...
```

---

## Plantilla: Modal Screen

Los modales se pushean sobre la pantalla actual y pueden retornar un valor.

```python
# src/dbsec/tui/screens/detail.py

from textual.app import ComposeResult
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Markdown
from textual.containers import Vertical, Horizontal
from ...models.finding import Finding


class DetailScreen(ModalScreen[None]):
    """
    Modal con el detalle completo de un Finding.
    Se abre al seleccionar un finding en FindingsTable.
    Retorna None (solo informativo).
    """

    CSS = """
    DetailScreen {
        align: center middle;
    }

    #modal-container {
        width: 80%;
        max-width: 100;
        height: auto;
        max-height: 80%;
        border: solid $accent;
        background: $panel;
        padding: 1 2;
    }

    #finding-check {
        text-style: bold;
        color: $text;
        margin-bottom: 1;
    }

    #finding-detail {
        color: $text-muted;
        margin-bottom: 1;
    }

    #evidence-box {
        background: $primary-background-darken-1;
        border: solid $primary-background-lighten-2;
        padding: 1;
        height: auto;
        max-height: 12;
    }

    #recommendation-box {
        border-left: solid $accent;
        padding: 0 1;
        color: $text;
        margin-top: 1;
    }
    """

    BINDINGS = [
        ("escape", "dismiss", "Cerrar"),
        ("c", "copy_recommendation", "Copiar recomendación"),
    ]

    def __init__(self, finding: Finding, **kwargs) -> None:
        super().__init__(**kwargs)
        self.finding = finding

    def compose(self) -> ComposeResult:
        f = self.finding
        from textual.widgets import Static
        import json

        with Vertical(id="modal-container"):
            # Header del finding
            yield Label(
                f"[{self._severity_color()}]{f.severity.value}[/] · "
                f"[bold]{f.check}[/bold]",
                id="finding-check"
            )
            yield Label(f"Scanner: {f.scanner} · Categoría: {f.category.value}")
            yield Label("")

            # Detalle
            yield Label("Detalle:", classes="section-label")
            yield Label(f.detail, id="finding-detail")

            # Evidencia raw (si existe)
            if f.raw_evidence:
                yield Label("Evidencia técnica:", classes="section-label")
                yield Static(
                    json.dumps(f.raw_evidence, indent=2),
                    id="evidence-box"
                )

            # Recomendación
            if f.recommendation:
                yield Label("")
                yield Label("Recomendación:", classes="section-label")
                yield Static(f.recommendation, id="recommendation-box")

            yield Label("")
            with Horizontal():
                yield Button("Cerrar [Esc]", id="close-btn", variant="default")
                if f.recommendation:
                    yield Button("Copiar recomendación [C]", id="copy-btn", variant="success")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "close-btn":
            self.dismiss()
        elif event.button.id == "copy-btn":
            self.action_copy_recommendation()

    def action_copy_recommendation(self) -> None:
        import pyperclip
        try:
            pyperclip.copy(self.finding.recommendation)
            self.notify("Recomendación copiada al portapapeles.", timeout=2)
        except Exception:
            self.notify("No se pudo copiar. pyperclip no disponible.", severity="warning")

    def action_dismiss(self) -> None:
        self.dismiss()

    def _severity_color(self) -> str:
        from ...models.finding import Severity
        return {
            Severity.CRITICAL: "red",
            Severity.HIGH:     "dark_orange",
            Severity.MEDIUM:   "yellow",
            Severity.LOW:      "cyan",
            Severity.INFO:     "bright_black",
        }.get(self.finding.severity, "white")
```

---

## Patrón: Screen con carga de datos

```python
class HistoryScreen(Screen):
    """Pantalla de historial de auditorías previas."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Volver"),
        Binding("enter", "view_report", "Ver reporte"),
        Binding("d", "diff_selected", "Comparar"),
    ]

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical():
            yield Label("Cargando historial...", id="loading-label")
            yield DataTable(id="history-table", show_header=True)
        yield Footer()

    def on_mount(self) -> None:
        self.run_worker(self._load_history(), name="load-history")

    async def _load_history(self) -> list[dict]:
        import asyncio
        from ...config import load_audit_history
        return await asyncio.to_thread(load_audit_history)

    def on_worker_state_changed(self, event) -> None:
        if event.worker.name != "load-history" or not event.worker.is_finished:
            return

        history = event.worker.result
        self.query_one("#loading-label").remove()

        table = self.query_one(DataTable)
        table.add_columns("Fecha", "Motor", "Host", "Score", "Critical", "High")

        for entry in history:
            table.add_row(
                entry["timestamp"],
                entry["engine"],
                entry["host"],
                str(entry["score"]),
                str(entry["critical"]),
                str(entry["high"]),
                key=entry["id"],
            )

    def action_view_report(self) -> None:
        table = self.query_one(DataTable)
        if table.cursor_row is not None:
            row_key = table.get_row_at(table.cursor_row)
            self.app.push_screen(ReportViewScreen(report_id=row_key))
```

---

## Navegación entre Screens

```python
# Ir a una screen (reemplaza la actual en el stack)
self.app.switch_screen("main")         # Usando nombre registrado en SCREENS
self.app.switch_screen(MainScreen())   # Instancia directa

# Push (agrega sobre la actual — Esc vuelve)
self.app.push_screen(DetailScreen(finding=f))
self.app.push_screen("profiles")

# Push con callback al volver
async def on_profile_selected(profile):
    self.app.current_dsn = profile.dsn

self.app.push_screen(ProfileScreen(), on_profile_selected)

# Dismiss (cierra la screen actual y retorna valor)
self.dismiss(result_value)    # En ModalScreen o Screen con retorno tipado

# En el llamador:
async def open_export_modal(self):
    format_chosen = await self.app.push_screen_wait(ExportScreen())
    if format_chosen:
        self._export_report(format_chosen)
```

---

## Checklist de entrega de Screen

- [ ] Hereda de `Screen` (full) o `ModalScreen` (modal)
- [ ] `compose()` define el layout completo y es sincrónico
- [ ] `on_mount()` inicia workers de carga si los necesita
- [ ] Binding `escape` → `pop_screen` o `dismiss` (siempre hay salida)
- [ ] Workers para todo I/O
- [ ] Handlers para todos los Messages de widgets hijos
- [ ] CSS en `CSS` class attr o en `dbsec.tcss` (no inline)
- [ ] Registrada en `DBSecApp.SCREENS` si es accesible por nombre
- [ ] Test: screen se monta sin errores
- [ ] Test: navegación de entrada y salida
- [ ] Test: workers completan y actualizan la UI
