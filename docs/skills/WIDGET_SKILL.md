---
name: widget
description: >
  Usar cuando se necesita implementar un nuevo Widget de Textual para DBSec CLI.
  Aplica para: nuevo widget desde cero, modificar un widget existente, agregar
  un reactive attribute, implementar un Message nuevo, o agregar keybindings
  a un widget. Trigger phrases: "nuevo widget", "componente TUI", "agregar
  reactive", "Widget para X", "mensaje entre widgets".
---

# SKILL: Implementar un Widget de Textual

## Antes de escribir código — checklist

1. **¿Qué estado necesita este widget?** → Definir como `reactive`
2. **¿Con quién necesita comunicarse?** → Definir Messages
3. **¿Tiene operaciones I/O?** → Usar Worker
4. **¿Qué keybindings necesita?** → Definir BINDINGS
5. **¿Qué estilos necesita?** → Agregar a `dbsec.tcss`

---

## Plantilla completa de Widget

```python
# src/dbsec/tui/widgets/{nombre}.py

from textual.app import ComposeResult
from textual.reactive import reactive
from textual.widget import Widget
from textual.binding import Binding
from textual.message import Message
# Importar widgets hijos que se usen en compose()
from textual.widgets import Label, Button, DataTable


class {NombreWidget}(Widget):
    """
    {Descripción de una línea del propósito del widget}.

    Reactive attributes:
        {attr}: {descripción y cuándo cambia}

    Messages emitidos:
        {NombreWidget}.{MensajeNombre}: {cuándo se emite}

    Keybindings:
        {key}: {acción}
    """

    # ── CSS class por defecto ──────────────────────────────────────
    DEFAULT_CSS = """
    {NombreWidget} {
        height: auto;
        border: solid $primary;
    }
    """
    # ⚠️ Preferir reglas en dbsec.tcss. DEFAULT_CSS solo para
    # estilos que son parte del contrato del widget (no del tema).

    # ── Keybindings ────────────────────────────────────────────────
    BINDINGS = [
        Binding("{key}", "action_{nombre}", "{Descripción}"),
    ]

    # ── Messages (comunicación hacia arriba) ───────────────────────
    class {EventoNombre}(Message):
        """Emitido cuando {condición}."""
        def __init__(self, {datos_relevantes}) -> None:
            self.{dato} = {dato}
            super().__init__()

    # ── Reactive attributes (estado interno) ───────────────────────
    {attr_name}: reactive[{tipo}] = reactive({valor_inicial})
    # recompose=True  → llama compose() cuando el reactive cambia
    # repaint=True    → solo redibuja sin recomponer (más eficiente)

    # ── Constructor ────────────────────────────────────────────────
    def __init__(self, {params_extra}, **kwargs) -> None:
        super().__init__(**kwargs)
        # Guardar params en self antes de compose()
        self.{param} = {param}

    # ── Ciclo de vida ──────────────────────────────────────────────
    def compose(self) -> ComposeResult:
        """
        Construir el árbol de widgets hijo.
        DEBE ser puro y sincrónico. Sin I/O, sin async.
        """
        yield Label(f"Estado: {self.{attr_name}}")
        yield Button("Acción", id="action-btn")

    def on_mount(self) -> None:
        """Llamado una vez cuando el widget se monta en el DOM."""
        # Aquí sí podemos inicializar estado, pero NO operaciones lentas.
        # Para I/O usar run_worker() aquí mismo.
        pass

    # ── Watchers (reacción a cambios de reactive) ──────────────────
    def watch_{attr_name}(self, new_value: {tipo}) -> None:
        """
        Llamado automáticamente cuando {attr_name} cambia.
        Actualizar widgets hijos aquí.
        """
        # Ejemplo: actualizar un label hijo
        try:
            self.query_one(Label).update(f"Estado: {new_value}")
        except Exception:
            pass  # Widget puede no estar montado aún

    # ── Event handlers ─────────────────────────────────────────────
    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "action-btn":
            self._handle_action()

    def on_key(self, event) -> None:
        if event.key == "{key}":
            self.action_{nombre}()

    # ── Actions ────────────────────────────────────────────────────
    def action_{nombre}(self) -> None:
        """Acción invocada por keybinding o programáticamente."""
        # Postear message hacia el padre / app
        self.post_message(self.{EventoNombre}({datos}))

    # ── Métodos privados ───────────────────────────────────────────
    def _handle_action(self) -> None:
        """Lógica interna del widget."""
        ...
```

---

## Patrones por tipo de widget

### Widget con DataTable

```python
class FindingsTable(Widget):
    findings: reactive[list[Finding]] = reactive([], recompose=True)

    def compose(self) -> ComposeResult:
        table = DataTable(id="dt", zebra_stripes=True, cursor_type="row")
        table.add_columns("Scanner", "Check", "Status", "Severity")
        for f in self.findings:
            table.add_row(
                f.scanner, f.check, f.status.value, f.severity.value,
                key=str(id(f)),    # key para recuperar el Finding original
            )
        yield table

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        finding = next(
            (f for f in self.findings if str(id(f)) == event.row_key.value),
            None
        )
        if finding:
            self.post_message(self.FindingSelected(finding))
```

### Widget con ProgressBar y Worker

```python
class ProgressPanel(Widget):
    progress: reactive[int] = reactive(0)
    current_scanner: reactive[str] = reactive("")

    def compose(self) -> ComposeResult:
        yield Label("", id="scanner-label")
        yield ProgressBar(total=100, show_eta=False, id="pb")

    def watch_progress(self, pct: int) -> None:
        try:
            self.query_one(ProgressBar).update(progress=pct)
        except Exception:
            pass

    def watch_current_scanner(self, name: str) -> None:
        try:
            self.query_one("#scanner-label", Label).update(
                f"Ejecutando: [bold]{name}[/bold]"
            )
        except Exception:
            pass

    def update_progress(self, scanner_name: str, pct: int) -> None:
        """Llamar desde call_from_thread() en el worker."""
        self.current_scanner = scanner_name
        self.progress = pct
```

### Widget con Input validado

```python
class DSNInput(Widget):

    class DSNSubmitted(Message):
        def __init__(self, dsn: str) -> None:
            self.dsn = dsn
            super().__init__()

    class DSNInvalid(Message):
        def __init__(self, reason: str) -> None:
            self.reason = reason
            super().__init__()

    def compose(self) -> ComposeResult:
        yield Input(
            placeholder="postgresql://user:pass@host:5432/db",
            id="dsn-field",
        )
        yield Label("", id="dsn-error")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        dsn = event.value.strip()
        error = self._validate_dsn(dsn)
        if error:
            self.query_one("#dsn-error", Label).update(f"[red]{error}[/red]")
            self.post_message(self.DSNInvalid(error))
        else:
            self.query_one("#dsn-error", Label).update("")
            self.post_message(self.DSNSubmitted(dsn))

    def _validate_dsn(self, dsn: str) -> str:
        """Retorna mensaje de error o '' si es válido."""
        from urllib.parse import urlparse
        try:
            parsed = urlparse(dsn)
            if parsed.scheme not in ("postgresql", "postgres", "mysql"):
                return f"Motor no soportado: '{parsed.scheme}'"
            if not parsed.hostname:
                return "Host requerido"
            return ""
        except Exception:
            return "DSN inválido"
```

### Widget con Checkbox list

```python
class ScannerList(Widget):

    class ScannerToggled(Message):
        def __init__(self, name: str, enabled: bool) -> None:
            self.name = name
            self.enabled = enabled
            super().__init__()

    SCANNERS = [
        ("ssl",      "SSL / TLS"),
        ("privs",    "Privilegios"),
        ("rls",      "Row Level Security"),
        ("audit",    "Logging / Audit"),
        ("password", "Contraseñas"),
        ("network",  "Red / Host"),
    ]

    def compose(self) -> ComposeResult:
        from textual.widgets import Checkbox
        yield Label("SCANNERS", classes="section-label")
        for key, label in self.SCANNERS:
            yield Checkbox(label, value=True, id=f"scanner-{key}")

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        scanner_name = event.checkbox.id.replace("scanner-", "")
        self.post_message(self.ScannerToggled(scanner_name, event.value))
```

---

## Estilos CSS para el nuevo widget

Agregar al final de `src/dbsec/tui/dbsec.tcss`:

```css
/* ── {NombreWidget} ── */
{NombreWidget} {
    height: auto;
    /* Usar variables de tema, nunca colores literales */
    border: solid $border-color;
    background: $panel;
    padding: 1;
}

{NombreWidget} .{clase-hija} {
    color: $text;
}

/* Estado activo / hover */
{NombreWidget}:focus {
    border: solid $accent;
}
```

**Variables de tema disponibles en `.tcss`:**

| Variable                          | Uso                              |
|-----------------------------------|----------------------------------|
| `$accent`                         | Color primario de la app         |
| `$primary`                        | Azul Textual por defecto         |
| `$panel`                          | Fondo de paneles                 |
| `$surface`                        | Superficie de widgets            |
| `$text`                           | Texto principal                  |
| `$text-muted`                     | Texto secundario                 |
| `$primary-background`             | Fondo de la app                  |
| `$primary-background-darken-1`    | Fondo más oscuro                 |
| `$primary-background-lighten-2`   | Bordes                           |

---

## Checklist de entrega del Widget

- [ ] Hereda de `Widget` (o subclase como `Static`, `ScrollableContainer`)
- [ ] Todo estado en `reactive` attributes
- [ ] Messages definidos para toda comunicación hacia afuera
- [ ] `compose()` es puro y sincrónico
- [ ] Operaciones I/O en `run_worker()` o `asyncio.to_thread()`
- [ ] Actualizaciones desde workers via `call_from_thread()`
- [ ] Watchers para todos los reactives que necesitan reflejarse en la UI
- [ ] Keybindings en `BINDINGS` (no en `on_key()` salvo casos especiales)
- [ ] Estilos en `dbsec.tcss` (no inline)
- [ ] Test: composición básica
- [ ] Test: reactive cambia → UI se actualiza
- [ ] Test: Message se emite en la condición correcta
