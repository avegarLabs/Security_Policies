# API_REFERENCE.md — Referencia Interna de DBSec CLI (TUI)

---

## 1. Modelos de Datos (Pydantic v2)

### `Severity`, `Status`, `Category`

```python
class Severity(str, Enum):
    CRITICAL = "CRITICAL"   # -25 pts score
    HIGH     = "HIGH"       # -15 pts score
    MEDIUM   = "MEDIUM"     # -8  pts score
    LOW      = "LOW"        # -3  pts score
    INFO     = "INFO"       # -0  pts score

class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"   # Motor no soportado o sin permisos

class Category(str, Enum):
    SSL     = "ssl"
    AUTH    = "auth"
    AUTHZ   = "authz"
    AUDIT   = "audit"
    CONFIG  = "config"
    NETWORK = "network"
```

### `Finding`

```python
class Finding(BaseModel):
    scanner:        str        # "ssl", "privs", etc.
    category:       Category
    check:          str        # Texto corto para la TUI (≤ 60 chars)
    status:         Status
    severity:       Severity
    detail:         str        # Mensaje técnico con valores encontrados
    recommendation: str = ""   # Acción correctiva. Vacío si PASS/SKIP.
    raw_evidence:   dict = {}  # Datos crudos para DetailScreen
```

### `AuditReport`

```python
class AuditReport(BaseModel):
    meta:               AuditMeta
    findings:           list[Finding]
    summary:            AuditSummary
    ai_recommendations: str = ""

    # Helpers
    def findings_by_scanner(self) -> dict[str, list[Finding]]: ...
    def findings_by_severity(self, sev: Severity) -> list[Finding]: ...
    def has_critical(self) -> bool: ...
    def compute_summary(self) -> None: ...
```

### `AuditMeta`

```python
class AuditMeta(BaseModel):
    timestamp:        datetime   # UTC
    engine:           str        # "PostgreSQL", "MySQL"
    version:          str        # "15.3"
    host:             str        # "db.example.com:5432"
    database:         str
    user:             str
    dsn_masked:       str        # Contraseña oculta para logs
    scan_duration_ms: int
```

### `AuditSummary`

```python
class AuditSummary(BaseModel):
    critical:    int = 0
    high:        int = 0
    medium:      int = 0
    low:         int = 0
    info:        int = 0
    score:       int = 100      # max(0, 100 - penalizaciones)
    pass_count:  int = 0
    skip_count:  int = 0
```

---

## 2. DBSecApp — Estado Global Reactivo

```python
class DBSecApp(App[None]):

    # ── Reactives accesibles desde cualquier Screen/Widget ──
    current_dsn:       reactive[str]                = reactive("")
    is_connected:      reactive[bool]               = reactive(False)
    selected_scanners: reactive[list[str]]          = reactive([...])
    current_report:    reactive[AuditReport | None] = reactive(None)
    is_scanning:       reactive[bool]               = reactive(False)
    dark:              reactive[bool]               = reactive(True)  # heredado de App

    # ── Acceso desde widgets ──
    # self.app.current_dsn
    # self.app.current_report
    # self.app.is_scanning
```

---

## 3. Messages del Sistema

Todos los messages están anidados en su widget emisor.

| Message                              | Emitido por       | Payload              | Escuchado en    |
|--------------------------------------|-------------------|----------------------|-----------------|
| `ScannerList.ScannerToggled`         | ScannerList       | name, enabled        | MainScreen      |
| `ProfileList.ProfileSelected`        | ProfileList       | profile (ConnectionProfile) | MainScreen |
| `DSNInput.DSNSubmitted`              | DSNInput          | dsn: str             | MainScreen      |
| `DSNInput.DSNInvalid`                | DSNInput          | reason: str          | MainScreen      |
| `FindingsTable.FindingSelected`      | FindingsTable     | finding: Finding     | MainScreen      |
| `ProgressPanel.ScanComplete`         | ProgressPanel     | report: AuditReport  | AuditScreen     |

**Naming de handler en el padre:**
`on_{widget_class_snake}_{message_class_snake}(event)`

Ejemplo: `on_scanner_list_scanner_toggled(event: ScannerList.ScannerToggled)`

---

## 4. AuditOrchestrator

```python
class AuditOrchestrator:

    def run(
        self,
        dsn: str,
        scanner_names: list[str] | None = None,
        with_ai: bool = True,
        progress_callback: Callable[[str, int], None] | None = None,
    ) -> AuditReport:
        """
        Ejecuta la auditoría completa de forma síncrona.
        En la TUI se llama desde asyncio.to_thread() dentro de un Worker.

        Args:
            dsn:               Connection string.
            scanner_names:     None = todos los scanners registrados.
            with_ai:           Llamar a Claude API para recomendaciones.
            progress_callback: fn(scanner_name, percent_0_to_100)
                               Llamada desde el thread del worker —
                               usar call_from_thread() para actualizar TUI.

        Raises:
            ConnectionError: Si no se puede conectar.
            ValueError:      Si el DSN es inválido.
        """
```

---

## 5. ConnectorFactory

```python
ConnectorFactory.from_dsn(dsn: str) -> AbstractConnector
```

| DSN scheme     | Conector               |
|----------------|------------------------|
| `postgresql`   | PostgreSQLConnector    |
| `postgres`     | PostgreSQLConnector    |
| `mysql`        | MySQLConnector         |

---

## 6. SCANNER_REGISTRY

```python
SCANNER_REGISTRY: dict[str, type[AbstractScanner]] = {
    "ssl":      SSLScanner,
    "privs":    PrivilegeScanner,
    "rls":      RLSScanner,
    "audit":    AuditScanner,
    "password": PasswordScanner,
    "network":  NetworkScanner,
}
```

---

## 7. AbstractConnector

```python
connector.connect()                          # Raises ConnectionError
connector.disconnect()                       # Idempotente
connector.execute(query, params) -> list[dict]
connector.fetch_one(query, params) -> dict | None
connector.get_server_version() -> str        # "15.3"
connector.get_engine_type() -> str           # "postgresql" | "mysql"
connector.is_connected -> bool               # property
```

---

## 8. AIAdvisor

```python
class AIAdvisor:
    def get_recommendations(self, report: AuditReport) -> str:
        """
        Genera recomendaciones via Claude API.
        Retorna "" si no hay findings FAIL/WARN o si la API falla.
        No propaga excepciones.
        """
```

Modelos disponibles:
- `claude-opus-4-6` — máxima calidad (default)
- `claude-sonnet-4-6` — equilibrio velocidad/calidad
- `claude-haiku-4-5-20251001` — mínimo costo/latencia

---

## 9. Colores TUI — Referencia rápida

### En Python (widgets)

```python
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
```

### En TCSS

```css
.severity-critical { color: $error; text-style: bold; }
.severity-high     { color: #ff8c00; text-style: bold; }
.severity-medium   { color: $warning; }
.severity-low      { color: $accent; }
.severity-info     { color: $text-muted; }
```

---

## 10. Exit Codes (modo headless)

| Código | Condición                                    |
|--------|----------------------------------------------|
| `0`    | Sin findings en nivel `--fail-on`            |
| `1`    | Findings en nivel `--fail-on`                |
| `2`    | Error de conexión                            |
| `3`    | DSN inválido                                 |
| `4`    | Error de escritura de archivo                |

---

## 11. Config (`~/.dbsec/config.toml`)

```toml
[defaults]
theme = "dark"
fail_on = "critical"
ai_recommendations = true
timeout = 10

[tui]
refresh_rate = 8
show_raw_evidence = false

[ai]
model = "claude-opus-4-6"
max_tokens = 1024

[profiles.prod]
dsn = "postgresql://auditor:***@prod-db:5432/app"
```
