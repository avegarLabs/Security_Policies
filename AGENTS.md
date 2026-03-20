# AGENTS.md — DBSec CLI (TUI)

Coding-agent reference for the **DBSec CLI** project: a Textual TUI for auditing
PostgreSQL and MySQL security policies.
Read `CLAUDE.md` for full context. This file covers commands and style rules.

---

## Build, Run & Install

```bash
# Create venv and install all dependencies (including dev extras)
python -m venv .venv && source .venv/bin/activate   # Linux/macOS
python -m venv .venv && .venv\Scripts\activate       # Windows
pip install -e ".[dev]"

# Launch TUI in development mode (hot reload + Textual devtools)
textual run --dev src/dbsec/tui/app.py

# Open the Textual widget inspector
textual console
```

---

## Test Commands

```bash
# Run the full test suite
pytest tests/ -v

# Run a single test file
pytest tests/test_tui/test_findings_table.py -v

# Run a single test by name
pytest tests/test_tui/test_findings_table.py::test_findings_table_renders -v

# Run a single test matching a keyword
pytest tests/ -k "test_audit_updates_findings" -v

# Generate / update TUI snapshot baselines
pytest tests/test_tui/ --snapshot-update

# Run only domain-layer tests (no Textual dependency)
pytest tests/test_scanners/ tests/test_connectors/ -v
```

> All TUI tests use `textual.testing.AppTest` with `async with app.run_test() as pilot:`.
> Domain tests (scanners, connectors) are synchronous and need no Textual.

---

## Lint & Type Checking

```bash
# Type checking (mypy strict recommended for public APIs)
mypy src/dbsec --ignore-missing-imports

# Linting (ruff covers flake8 + isort + pyupgrade)
ruff check src/ tests/

# Auto-fix lint issues
ruff check --fix src/ tests/

# Format
ruff format src/ tests/
```

---

## Dependency Rules (enforced — never break these)

```
models/       ← no internal imports
connectors/   ← imports models/ only
scanners/     ← imports models/, connectors/ only
orchestrator  ← imports connectors/, scanners/, models/, ai/, config
ai/           ← imports models/ only
reporters/    ← imports models/ only
tui/          ← imports orchestrator, models, config  ← NEVER imported by domain layers
cli/          ← imports orchestrator, reporters, config
```

`from dbsec.tui import ...` is **absolutely forbidden** inside `scanners/`,
`connectors/`, `models/`, `ai/`, or `reporters/`.

---

## Code Style

### Python version & types

- **Python 3.11+**. Use `tomllib` (stdlib), `match/case`, `X | Y` union syntax.
- **Full type hints** on every public function and method signature.
- Use `list[T]`, `dict[K, V]`, `tuple[T, ...]` (lowercase, PEP 585).
- `X | None` preferred over `Optional[X]`.

### Imports

```python
# Order: stdlib → third-party → internal (separated by blank lines)
import asyncio
import json
from typing import Callable

from textual.app import ComposeResult
from textual.reactive import reactive

from ..models.finding import Finding, Severity
```

- Relative imports inside `src/dbsec/`.
- Never `import *`.
- Lazy-import large third-party libs inside functions only if startup cost matters.

### Naming conventions

| Entity               | Convention          | Example                         |
|----------------------|---------------------|---------------------------------|
| App class            | `PascalCase` + App  | `DBSecApp`                      |
| Screen class         | `PascalCase` + Screen | `MainScreen`, `DetailScreen`  |
| Widget class         | `PascalCase`        | `FindingsTable`, `ScoreGauge`   |
| Message class        | `PascalCase` (nested) | `FindingsTable.FindingSelected` |
| Scanner class        | `PascalCase` + Scanner | `SSLScanner`                 |
| Connector class      | `PascalCase` + Connector | `PostgreSQLConnector`       |
| CSS ids              | `kebab-case`        | `#findings-panel`               |
| CSS classes          | `kebab-case`        | `.severity-critical`            |
| Private methods      | `_snake_case`       | `_parse_dsn`, `_check_pg_ssl`   |
| Scanner check methods | `_check_{engine}_{name}` | `_check_pg_ssl_required` |
| Worker methods       | `_*_worker` suffix  | `_run_audit_worker`             |
| Message handler      | `on_{widget_snake}_{msg_snake}` | `on_scanner_list_scanner_toggled` |

### Formatting

- 4-space indentation, no tabs.
- Max line length: **100 characters**.
- One class per file in `tui/screens/` and `tui/widgets/`.
- Group class sections with `# ── Section ──` comment separators (see CLAUDE.md patterns).

---

## Textual-specific Rules

### State

- **All widget/screen state that must reflect in the UI lives in `reactive` attributes.**
- Use `recompose=True` when a reactive change requires rebuilding the widget tree.
- Use `repaint=True` (default) for lighter updates that only redraw.
- Never mutate widgets directly from sibling widgets — post a `Message` instead.

### compose()

- Must be **pure and synchronous**: no I/O, no `await`, no BD queries.
- Never call `refresh()` manually; reactive changes handle updates automatically.

### Workers (all I/O goes here)

```python
def action_start(self) -> None:
    self.run_worker(self._my_worker(), exclusive=True, name="my-worker")

async def _my_worker(self):
    result = await asyncio.to_thread(blocking_call)
    return result

def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
    if event.worker.name == "my-worker" and event.worker.is_finished:
        self._handle_result(event.worker.result)
```

- Use `call_from_thread()` to update the UI from inside a worker thread.
- Never `await` blocking operations (psycopg2, mysql-connector) directly on the event loop.

### Messages

- Define `Message` subclasses **nested inside the emitting widget**.
- Post with `self.post_message(self.MyMessage(...))`.
- Handle in the parent Screen with `on_{widget_snake}_{message_snake}(event)`.

### CSS

- All styles go in `src/dbsec/tui/dbsec.tcss` or the `CSS` class attribute on Screen.
- **Never** use `widget.styles.x = ...` inline Python, except in rare justified cases.
- Use theme variables (`$accent`, `$panel`, `$text-muted`, etc.) — never hard-coded hex colors.
- Add classes with `widget.add_class("severity-critical")` for dynamic styling.

---

## Scanner Rules

- `scan()` **never raises** — catch all exceptions and return `Finding(status=SKIP)`.
- One `_check_{engine}_{name}()` method per check, dispatched in `scan()`.
- Only `SELECT` / `SHOW` queries — never DML or DDL.
- `raw_evidence` must be non-empty for `FAIL`/`WARN` findings.
- `recommendation` must be non-empty for `FAIL`/`WARN` findings.
- Register every new scanner in `SCANNER_REGISTRY` in `scanners/registry.py`.

---

## Connector Rules

- `connect()` wraps driver exceptions into `ConnectionError` with a descriptive message.
- `execute()` always returns `list[dict]` (never tuples or `None`).
- `disconnect()` is idempotent — safe to call multiple times.
- DSN passwords must be URL-decoded (`urllib.parse.unquote`).
- `_mask_dsn()` hides the password in any log output.
- Register in `ConnectorFactory._ENGINE_MAP` in `connectors/factory.py`.

---

## Error Handling

- Domain layers (scanners, connectors) convert driver exceptions to typed project
  exceptions (`ConnectionError`, `RuntimeError`) before re-raising.
- `AIAdvisor.get_recommendations()` must never propagate exceptions — return `""` on failure.
- `scan()` methods must never propagate exceptions — return `[self._skip(...)]` on failure.
- TUI actions check preconditions (e.g. `is_connected`, `is_scanning`) and use
  `self.notify(msg, severity="warning")` instead of raising.

---

## Environment Variables

```bash
ANTHROPIC_API_KEY="sk-ant-..."       # Required for AI recommendations
DBSEC_DEFAULT_DSN="postgresql://..." # Optional default DSN
```

Never commit secrets. DSNs in config (`~/.dbsec/config.toml`) have passwords masked.

---

## Key Reference Files

| File                  | Contents                                         |
|-----------------------|--------------------------------------------------|
| `CLAUDE.md`           | Full Textual patterns, anti-patterns, CSS guide  |
| `ARCHITECTURE.md`     | Component tree, data flow, design decisions      |
| `API_REFERENCE.md`    | Pydantic models, Messages table, exit codes      |
| `WIDGET_SKILL.md`     | Widget implementation template + checklist       |
| `SCREEN_SKILL.md`     | Screen implementation template + checklist       |
| `SCANNER_SKILL.md`    | Scanner implementation template + checklist      |
| `CONNECTOR_SKILL.md`  | Connector implementation template + checklist    |
| `SCANNERS_SPEC.md`    | SQL reference queries per engine and scanner     |
