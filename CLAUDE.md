# CLAUDE.md — Guía de Desarrollo con IA para DBSec CLI (TUI)

> Archivo de instrucciones para sesiones de desarrollo asistido por IA.
> Leer completo antes de generar cualquier código. Las secciones marcadas
> con ⚠️ son críticas y deben consultarse antes de cada tarea relacionada.

---

## 1. Contexto del Proyecto

**DBSec CLI** es una herramienta Python con interfaz TUI (Terminal User Interface) construida
con **Textual** para auditar políticas de seguridad en bases de datos PostgreSQL y MySQL.

### Stack tecnológico

| Capa            | Tecnología                                  |
|-----------------|---------------------------------------------|
| TUI Framework   | **Textual 0.61+**                           |
| Estilos TUI     | Textual CSS (`.tcss`)                       |
| CLI headless    | Typer 0.12+ (para modo CI/CD)               |
| Output rico     | Rich 13+ (integrado en Textual)             |
| Drivers BD      | psycopg2-binary (PG), mysql-connector (MySQL)|
| Modelos         | Pydantic v2                                 |
| IA              | Anthropic SDK (Claude API)                  |
| SSL Analysis    | cryptography (PyCA)                         |
| Exportación     | Jinja2 (HTML), stdlib json                  |
| Config          | tomllib (stdlib 3.11) + tomli-w             |
| Empaquetado     | pyproject.toml + hatchling                  |

### Principios de diseño

1. **TUI first** — la experiencia principal es la interfaz Textual. Headless es secundario.
2. **Async nativo** — Textual es async. Toda operación bloqueante (BD, IA) usa `Worker`.
3. **Reactividad** — el estado de la app vive en `reactive` attributes. La UI se actualiza sola.
4. **Separación TUI / dominio** — los scanners, connectors y modelos no conocen Textual.
5. **Modularidad** — cada Screen y Widget es independiente y testeble en aislamiento.
6. **Zero secrets en código** — credenciales solo por DSN o variables de entorno.

---

## 2. ⚠️ Conceptos Clave de Textual

Antes de escribir cualquier widget o screen, entender estos conceptos.

### App, Screen, Widget

```
DBSecApp (App)                  ← Root. Gestiona screens y tema.
  └─ MainScreen (Screen)        ← Una "pantalla". Maneja layout y eventos.
       ├─ SidebarWidget         ← Widget compuesto (contiene otros widgets)
       │    ├─ ScannerList      ← Widget hoja
       │    └─ ProfileList      ← Widget hoja
       ├─ FindingsPanel         ← Widget compuesto
       │    ├─ FindingsTable    ← Widget hoja (DataTable)
       │    └─ ScoreGauge       ← Widget hoja (ProgressBar custom)
       └─ StatusBar             ← Widget hoja
```

### Reactive attributes — cómo fluye el estado

```python
from textual.reactive import reactive

class FindingsPanel(Widget):
    # Declarar reactive en la clase
    findings: reactive[list[Finding]] = reactive([], recompose=True)
    score: reactive[int] = reactive(100)

    def watch_score(self, new_score: int) -> None:
        """Llamado automáticamente cuando `score` cambia."""
        self.query_one(ScoreGauge).update(new_score)

    def watch_findings(self, new_findings: list[Finding]) -> None:
        """Llamado automáticamente cuando `findings` cambia."""
        # recompose=True ya dispara compose() automáticamente
        pass
```

**Regla**: nunca llames a `refresh()` ni manipules widgets directamente desde fuera.
Muta el reactive y deja que Textual propague el cambio.

### Workers — operaciones async

```python
from textual.worker import Worker, get_current_worker

class MainScreen(Screen):

    def action_run_audit(self) -> None:
        """Inicia el scan en un Worker para no bloquear la TUI."""
        self.run_worker(self._audit_worker(), exclusive=True, name="audit")

    async def _audit_worker(self) -> AuditReport:
        worker = get_current_worker()
        orchestrator = AuditOrchestrator()

        def on_progress(scanner_name: str, pct: int) -> None:
            # Postear mensaje a la TUI desde el worker
            self.app.call_from_thread(
                self.query_one(ProgressPanel).update_progress,
                scanner_name, pct
            )

        report = await asyncio.to_thread(
            orchestrator.run,
            dsn=self.app.current_dsn,
            scanner_names=self.app.selected_scanners,
            progress_callback=on_progress,
        )
        return report

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        if event.worker.name == "audit" and event.worker.is_finished:
            report = event.worker.result
            self.query_one(FindingsPanel).findings = report.findings
```

**Regla**: toda llamada a BD, IA, o sistema de archivos va en `run_worker()`.
Nunca uses `await` directamente en handlers de eventos para operaciones lentas.

### Messages — comunicación entre widgets

```python
# Definir el mensaje en el widget emisor
class ScannerList(Widget):

    class ScannerToggled(Message):
        def __init__(self, scanner_name: str, enabled: bool) -> None:
            self.scanner_name = scanner_name
            self.enabled = enabled
            super().__init__()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        self.post_message(self.ScannerToggled(
            scanner_name=event.checkbox.id,
            enabled=event.value,
        ))

# Escuchar en el Screen padre
class MainScreen(Screen):

    def on_scanner_list_scanner_toggled(
        self, event: ScannerList.ScannerToggled
    ) -> None:
        if event.enabled:
            self.app.selected_scanners.append(event.scanner_name)
        else:
            self.app.selected_scanners.remove(event.scanner_name)
```

**Naming del handler**: `on_{widget_class_snake}_{message_class_snake}`.

### compose() — construir el árbol de widgets

```python
class MainScreen(Screen):

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal():
            yield SidebarWidget(id="sidebar")
            with Vertical(id="main-panel"):
                yield FindingsPanel(id="findings")
                yield AIPanel(id="ai-panel")
        yield StatusBar(id="status-bar")
        yield Footer()
```

**Regla**: `compose()` es puro y sincrónico. No hace queries a BD ni lógica de negocio.

---

## 3. Estructura de Directorios (canónica)

```
src/dbsec/
├── __init__.py
├── main.py                      # Entry point: decide TUI o headless
│
├── tui/                         # ⬅ Capa Textual — NO importar en scanners/connectors
│   ├── __init__.py
│   ├── app.py                   # DBSecApp(App) — root de la aplicación
│   ├── dbsec.tcss               # Estilos globales Textual CSS
│   │
│   ├── screens/                 # Una clase por archivo, hereda Screen
│   │   ├── __init__.py
│   │   ├── main.py              # MainScreen — layout principal
│   │   ├── audit.py             # AuditScreen — scan en progreso
│   │   ├── detail.py            # DetailScreen — modal de finding
│   │   ├── profiles.py          # ProfileScreen — gestión de perfiles
│   │   └── history.py           # HistoryScreen — auditorías previas
│   │
│   └── widgets/                 # Widgets reutilizables
│       ├── __init__.py
│       ├── scanner_list.py      # ScannerList(Widget) — checkboxes de scanners
│       ├── findings_table.py    # FindingsTable(Widget) — DataTable de findings
│       ├── score_gauge.py       # ScoreGauge(Widget) — indicador visual de score
│       ├── ai_panel.py          # AIPanel(Widget) — recomendaciones IA
│       ├── dsn_input.py         # DSNInput(Widget) — input con validación
│       └── progress_panel.py    # ProgressPanel(Widget) — progreso del scan
│
├── cli/                         # Typer — modo headless CI/CD
│   ├── __init__.py
│   └── audit.py                 # @app.command("audit")
│
├── connectors/                  # Abstracción BD — sin dependencia de Textual
│   ├── base.py
│   ├── postgres.py
│   ├── mysql.py
│   └── factory.py
│
├── scanners/                    # Scanners de seguridad — sin dependencia de Textual
│   ├── base.py
│   ├── registry.py
│   ├── ssl_scanner.py
│   ├── privilege_scanner.py
│   ├── rls_scanner.py
│   ├── audit_scanner.py
│   ├── password_scanner.py
│   └── network_scanner.py
│
├── models/                      # Pydantic models — compartidos por TUI y headless
│   ├── finding.py
│   ├── report.py
│   └── connection.py
│
├── reporters/                   # Para exportación desde TUI y headless
│   ├── base.py
│   ├── json_reporter.py
│   └── html_reporter.py
│
├── ai/
│   └── advisor.py
│
├── config.py
└── orchestrator.py
```

**Regla de dependencias**:
```
tui/ → puede importar de: models/, connectors/, scanners/, orchestrator, ai/, config
connectors/ → NO importa de tui/
scanners/   → NO importa de tui/
models/     → NO importa de tui/, connectors/, scanners/
```

---

## 4. DBSecApp — La Aplicación Raíz

```python
# src/dbsec/tui/app.py

from textual.app import App, ComposeResult
from textual.reactive import reactive
from textual.binding import Binding
from .screens.main import MainScreen
from ..models.finding import Finding


class DBSecApp(App[None]):
    """
    Aplicación TUI principal de DBSec CLI.
    Gestiona el estado global y la navegación entre screens.
    """

    CSS_PATH = "dbsec.tcss"
    TITLE = "DBSec CLI"
    SUB_TITLE = "Database Security Audit"

    BINDINGS = [
        Binding("f1", "push_screen('main')",    "Home",     show=True),
        Binding("f2", "push_screen('history')", "History",  show=True),
        Binding("f3", "push_screen('profiles')","Profiles", show=True),
        Binding("f5", "run_audit",              "Audit",    show=True),
        Binding("f8", "export_report",          "Export",   show=True),
        Binding("ctrl+t", "toggle_theme",       "Theme",    show=False),
        Binding("ctrl+q", "quit",               "Quit",     show=True),
        Binding("question_mark", "show_help",   "Help",     show=False),
    ]

    # ── Estado global reactivo ─────────────────────────────────────
    current_dsn:       reactive[str]           = reactive("")
    is_connected:      reactive[bool]          = reactive(False)
    selected_scanners: reactive[list[str]]     = reactive(
        ["ssl", "privs", "rls", "audit", "password", "network"]
    )
    current_report:    reactive[AuditReport | None] = reactive(None)
    is_scanning:       reactive[bool]          = reactive(False)

    # ── Screens registradas ────────────────────────────────────────
    SCREENS = {
        "main":     MainScreen,
        "history":  HistoryScreen,
        "profiles": ProfileScreen,
    }

    def compose(self) -> ComposeResult:
        yield MainScreen()

    def action_toggle_theme(self) -> None:
        self.dark = not self.dark

    def action_run_audit(self) -> None:
        if not self.is_connected:
            self.notify("Sin conexión activa. Ingresa un DSN primero.", severity="warning")
            return
        if self.is_scanning:
            self.notify("Scan en progreso.", severity="warning")
            return
        self.push_screen(AuditScreen())

    def action_export_report(self) -> None:
        if self.current_report is None:
            self.notify("No hay reporte para exportar. Ejecuta un audit primero.", severity="warning")
            return
        self.push_screen(ExportScreen(report=self.current_report))

    def watch_current_dsn(self, dsn: str) -> None:
        """Al cambiar DSN, marcar como desconectado hasta reconectar."""
        self.is_connected = False
```

---

## 5. Patrón de Implementación de Widgets

### Estructura estándar de un Widget

```python
# src/dbsec/tui/widgets/findings_table.py

from textual.app import ComposeResult
from textual.reactive import reactive
from textual.widget import Widget
from textual.widgets import DataTable, Label
from textual.containers import Vertical
from ...models.finding import Finding, Severity, Status


# Paleta de colores por severidad (usar en CSS y en código)
SEVERITY_COLORS = {
    Severity.CRITICAL: "red",
    Severity.HIGH:     "dark_orange",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "bright_black",
}

STATUS_ICONS = {
    Status.PASS: ("✓", "green"),
    Status.FAIL: ("✗", "red"),
    Status.WARN: ("!", "yellow"),
    Status.SKIP: ("–", "bright_black"),
}


class FindingsTable(Widget):
    """
    Tabla interactiva de findings de seguridad.

    Reactive:
        findings: lista de Finding a mostrar
        filter_severity: si no es None, solo muestra esa severidad

    Messages emitidos:
        FindingSelected(finding): al hacer Enter sobre un finding
    """

    # ── Messages ───────────────────────────────────────────────────
    class FindingSelected(Message):
        def __init__(self, finding: Finding) -> None:
            self.finding = finding
            super().__init__()

    # ── Reactives ──────────────────────────────────────────────────
    findings: reactive[list[Finding]] = reactive([], recompose=True)
    filter_severity: reactive[Severity | None] = reactive(None)

    # ── Compose ────────────────────────────────────────────────────
    def compose(self) -> ComposeResult:
        visible = self._filtered_findings()
        if not visible:
            yield Label("No hay findings para mostrar.", id="empty-label")
            return

        table = DataTable(id="findings-dt", zebra_stripes=True, cursor_type="row")
        table.add_columns("Scanner", "Check", "Status", "Severity", "Detalle")
        for f in visible:
            icon, color = STATUS_ICONS[f.status]
            sev_color   = SEVERITY_COLORS[f.severity]
            table.add_row(
                f.scanner,
                f.check,
                f"[{color}]{icon} {f.status.value}[/{color}]",
                f"[{sev_color}]{f.severity.value}[/{sev_color}]",
                f.detail[:60] + ("…" if len(f.detail) > 60 else ""),
                key=str(id(f)),     # key único para recuperar el Finding
            )
        yield table

    # ── Handlers ───────────────────────────────────────────────────
    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        finding = self._finding_by_key(event.row_key.value)
        if finding:
            self.post_message(self.FindingSelected(finding))

    def on_key(self, event) -> None:
        if event.key == "f":
            self._cycle_severity_filter()
        elif event.key == "slash":
            self.app.push_screen(SearchScreen(callback=self._apply_search))

    # ── Helpers ────────────────────────────────────────────────────
    def _filtered_findings(self) -> list[Finding]:
        if self.filter_severity is None:
            return self.findings
        return [f for f in self.findings if f.severity == self.filter_severity]

    def _finding_by_key(self, key: str) -> Finding | None:
        for f in self.findings:
            if str(id(f)) == key:
                return f
        return None

    def _cycle_severity_filter(self) -> None:
        levels = [None, Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
        idx = levels.index(self.filter_severity)
        self.filter_severity = levels[(idx + 1) % len(levels)]
        label = self.filter_severity.value if self.filter_severity else "ALL"
        self.notify(f"Filtro: {label}", timeout=1.5)
```

### Patrón de Screen con Worker

```python
# src/dbsec/tui/screens/audit.py

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Header, Footer, Label, ProgressBar, Log
from textual.worker import Worker
from textual.containers import Vertical, Center
import asyncio
from ...orchestrator import AuditOrchestrator
from ...models.report import AuditReport


class AuditScreen(Screen[AuditReport]):
    """
    Pantalla de auditoría en progreso.
    Retorna AuditReport al cerrarse (via dismiss).
    """

    BINDINGS = [("ctrl+c", "cancel_scan", "Cancelar")]

    def compose(self) -> ComposeResult:
        yield Header()
        with Center():
            with Vertical(id="audit-container"):
                yield Label("Ejecutando auditoría de seguridad...", id="audit-title")
                yield ProgressBar(id="scan-progress", total=100, show_eta=False)
                yield Label("Iniciando...", id="current-scanner")
                yield Log(id="scan-log", max_lines=20)
        yield Footer()

    def on_mount(self) -> None:
        """Iniciar el worker al montar la pantalla."""
        self.run_worker(self._run_audit(), exclusive=True, name="audit-worker")

    async def _run_audit(self) -> AuditReport:
        orchestrator = AuditOrchestrator()
        log = self.query_one(Log)
        progress = self.query_one(ProgressBar)
        current_label = self.query_one("#current-scanner", Label)

        def on_progress(scanner_name: str, pct: int) -> None:
            self.app.call_from_thread(
                self._update_progress, scanner_name, pct
            )

        self.app.call_from_thread(log.write_line, "Conectando a la base de datos...")

        report = await asyncio.to_thread(
            orchestrator.run,
            dsn=self.app.current_dsn,
            scanner_names=self.app.selected_scanners,
            progress_callback=on_progress,
        )
        return report

    def _update_progress(self, scanner_name: str, pct: int) -> None:
        self.query_one(ProgressBar).update(progress=pct)
        self.query_one("#current-scanner", Label).update(f"Ejecutando: {scanner_name}")
        self.query_one(Log).write_line(f"[{pct:3d}%] {scanner_name} completado")

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        if event.worker.name != "audit-worker":
            return
        if event.worker.is_finished:
            self.app.current_report = event.worker.result
            self.app.is_scanning = False
            self.dismiss(event.worker.result)
        elif event.worker.is_cancelled:
            self.app.is_scanning = False
            self.dismiss(None)

    def action_cancel_scan(self) -> None:
        self.workers.cancel_node(self)
```

---

## 6. Textual CSS (`.tcss`) — Guía de Estilos

```css
/* src/dbsec/tui/dbsec.tcss */

/* ── Variables de color (usar siempre estas, no valores literales) ── */
$accent:       #00ff9d;
$accent-dim:   #00c97a;
$danger:       #ff3b5c;
$warning:      #ffb700;
$info:         #4fc3f7;
$surface:      $panel;
$border-color: $primary-background-lighten-2;

/* ── Layout principal ── */
MainScreen {
    layout: grid;
    grid-size: 2;
    grid-columns: 22 1fr;
}

/* ── Sidebar ── */
#sidebar {
    width: 22;
    height: 100%;
    border-right: solid $border-color;
    background: $panel;
    padding: 1;
}

ScannerList {
    height: auto;
    margin-bottom: 1;
}

ScannerList .label {
    color: $text-muted;
    text-style: bold;
    margin-bottom: 1;
}

/* ── Panel central ── */
#main-panel {
    layout: vertical;
    height: 100%;
}

FindingsTable {
    height: 1fr;
    border: solid $border-color;
    margin: 1;
}

FindingsTable DataTable {
    height: 100%;
}

/* ── Score Gauge ── */
ScoreGauge {
    height: 3;
    margin: 0 1;
}

ScoreGauge ProgressBar {
    width: 1fr;
}

ScoreGauge .score-critical { color: $danger;  }
ScoreGauge .score-warning  { color: $warning; }
ScoreGauge .score-good     { color: $accent;  }

/* ── AI Panel ── */
AIPanel {
    height: 6;
    border: solid $accent-dim;
    margin: 0 1 1 1;
    padding: 0 1;
    background: $panel;
}

AIPanel .ai-label {
    color: $warning;
    text-style: bold;
}

/* ── Status Bar ── */
StatusBar {
    height: 1;
    background: $primary-background-darken-1;
    padding: 0 1;
    color: $text-muted;
}

StatusBar .connected    { color: $accent; }
StatusBar .disconnected { color: $text-muted; }
StatusBar .scanning     { color: $warning; text-style: bold; }

/* ── AuditScreen ── */
#audit-container {
    width: 60;
    height: auto;
    padding: 2 3;
    border: solid $accent-dim;
    background: $panel;
}

#audit-title {
    text-align: center;
    text-style: bold;
    color: $accent;
    margin-bottom: 1;
}

/* ── DetailScreen (modal) ── */
DetailScreen {
    align: center middle;
}

#detail-modal {
    width: 80%;
    max-width: 100;
    height: auto;
    max-height: 80%;
    border: solid $accent;
    background: $panel;
    padding: 1 2;
}

/* ── Badges de severidad ── */
.severity-critical { color: $danger;  text-style: bold; }
.severity-high     { color: #ff8c00;  text-style: bold; }
.severity-medium   { color: $warning; }
.severity-low      { color: $info;    }
.severity-info     { color: $text-muted; }

.status-pass { color: $accent; }
.status-fail { color: $danger; }
.status-warn { color: $warning; }
.status-skip { color: $text-muted; }
```

---

## 7. Modelos de Datos (fuente de verdad)

Los modelos de dominio **no dependen de Textual** y son compartidos por TUI y headless.

```python
# src/dbsec/models/finding.py  — Ver docs/API_REFERENCE.md para spec completa

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"

class Category(str, Enum):
    SSL     = "ssl"
    AUTH    = "auth"
    AUTHZ   = "authz"
    AUDIT   = "audit"
    CONFIG  = "config"
    NETWORK = "network"

class Finding(BaseModel):
    scanner:        str
    category:       Category
    check:          str
    status:         Status
    severity:       Severity
    detail:         str
    recommendation: str  = ""
    raw_evidence:   dict = Field(default_factory=dict)
```

---

## 8. Reglas de Código

### Obligatorias

- **Type hints completos** en todas las funciones y métodos públicos
- **`reactive` para todo estado** que deba reflejarse en la UI — nunca mutar widgets directamente
- **Workers para todo I/O** — BD, IA, sistema de archivos, red
- **`call_from_thread()`** para actualizar la UI desde un worker
- **Messages para comunicación entre widgets** — no referencias directas entre siblings
- **CSS en `.tcss`** — no `styles.` inline en Python salvo casos muy justificados
- **`compose()` es puro** — sin side effects, sin queries, sin async

### Naming

```
App class:      PascalCase + App     DBSecApp
Screen class:   PascalCase + Screen  MainScreen, DetailScreen
Widget class:   PascalCase           FindingsTable, ScoreGauge
Message class:  PascalCase (nested)  FindingsTable.FindingSelected
CSS ids:        kebab-case           #findings-panel, #scan-progress
CSS classes:    kebab-case           .severity-critical, .status-pass
TCSS file:      app name             dbsec.tcss
```

### Estructura de un test de Widget (snapshot)

```python
# tests/test_tui/test_findings_table.py

import pytest
from textual.testing import AppTest
from dbsec.tui.app import DBSecApp
from dbsec.models.finding import Finding, Severity, Status, Category


@pytest.fixture
def sample_findings() -> list[Finding]:
    return [
        Finding(
            scanner="ssl", category=Category.SSL,
            check="SSL habilitado", status=Status.PASS,
            severity=Severity.INFO, detail="ssl=on",
        ),
        Finding(
            scanner="ssl", category=Category.SSL,
            check="SSL requerido", status=Status.FAIL,
            severity=Severity.HIGH, detail="3 reglas host sin SSL",
            recommendation="Usar hostssl en pg_hba.conf",
        ),
    ]


async def test_findings_table_renders(sample_findings):
    app = DBSecApp()
    async with app.run_test() as pilot:
        screen = app.query_one("MainScreen")
        table = screen.query_one("FindingsTable")
        table.findings = sample_findings
        await pilot.pause()
        assert app.query_one("DataTable").row_count == 2


async def test_finding_selected_message(sample_findings):
    app = DBSecApp()
    received: list = []

    async with app.run_test() as pilot:
        table = app.query_one("FindingsTable")
        table.findings = sample_findings

        app.on_findings_table_finding_selected = lambda e: received.append(e.finding)

        await pilot.click("DataTable")
        await pilot.press("enter")
        assert len(received) == 1
```

---

## 9. Anti-patrones — NUNCA hacer esto

```python
# ❌ Manipular widget directamente desde otro widget
class SidebarWidget(Widget):
    def on_button_pressed(self, event):
        # MAL: referencia directa a sibling
        self.app.query_one(FindingsTable).findings = []

# ✅ Postear Message y manejar en el Screen padre
class SidebarWidget(Widget):
    class ClearRequested(Message): pass

    def on_button_pressed(self, event):
        self.post_message(self.ClearRequested())

class MainScreen(Screen):
    def on_sidebar_widget_clear_requested(self, event):
        self.query_one(FindingsTable).findings = []

# ❌ Operación bloqueante en handler de evento
def on_button_pressed(self, event):
    connector.connect()        # Bloquea la TUI completa
    report = orchestrator.run()

# ✅ Worker para operaciones bloqueantes
def on_button_pressed(self, event):
    self.run_worker(self._connect_worker(), name="connect")

async def _connect_worker(self):
    return await asyncio.to_thread(connector.connect)

# ❌ Estado mutable en variable de instancia normal
class FindingsTable(Widget):
    def __init__(self):
        self._findings = []    # No reactivo — la UI no se actualiza

# ✅ Estado en reactive
class FindingsTable(Widget):
    findings: reactive[list[Finding]] = reactive([], recompose=True)

# ❌ Importar Textual desde capas de dominio
# src/dbsec/scanners/ssl_scanner.py
from textual.app import App   # ❌ ABSOLUTAMENTE PROHIBIDO

# ❌ Estilos inline en Python
widget.styles.background = "red"   # Evitar salvo casos muy específicos

# ✅ Estilos en .tcss y clases CSS
widget.add_class("severity-critical")
```

---

## 10. Skills de referencia para IA

Para tareas específicas de la TUI, consultar:

| Tarea                              | Skill                              |
|------------------------------------|------------------------------------|
| Implementar nuevo Widget           | `docs/skills/WIDGET_SKILL.md`      |
| Implementar nueva Screen           | `docs/skills/SCREEN_SKILL.md`      |
| Implementar nuevo Scanner          | `docs/skills/SCANNER_SKILL.md`     |
| Implementar nuevo Connector        | `docs/skills/CONNECTOR_SKILL.md`   |
| Modelos de datos y API interna     | `docs/API_REFERENCE.md`            |
| SQL de referencia por motor        | `docs/SCANNERS_SPEC.md`            |
| Arquitectura general               | `docs/ARCHITECTURE.md`             |
