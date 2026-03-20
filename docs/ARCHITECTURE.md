# ARCHITECTURE.md — Arquitectura DBSec CLI (TUI)

---

## Diagrama General

```
┌───────────────────────────────────────────────────────────────────────────┐
│                            Entry Point                                     │
│                         src/dbsec/main.py                                  │
│                                                                            │
│   sin args / dbsec ui          dbsec audit <DSN> [flags]                  │
│          │                              │                                  │
│          ▼                              ▼                                  │
│   DBSecApp(App).run()        Typer CLI headless                            │
│   (Modo TUI)                 (Modo CI/CD)                                  │
└────────────┬────────────────────────────┬─────────────────────────────────┘
             │                            │
             │                            │ (mismas capas de dominio)
             ▼                            ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                        AuditOrchestrator                                    │
│                                                                            │
│  1. ConnectorFactory.from_dsn(dsn)  →  AbstractConnector                  │
│  2. Instanciar scanners del SCANNER_REGISTRY                               │
│  3. Pipeline: scanner.scan() → list[Finding]  (con progress_callback)     │
│  4. Construir AuditReport (Pydantic)                                       │
│  5. AIAdvisor.get_recommendations(report)  (opcional)                      │
└──────────────┬─────────────────────────────────────────────────────────────┘
               │
       ┌───────┴────────┐
       ▼                ▼
ConnectorFactory    Scanner Pipeline
       │            SSLScanner · PrivilegeScanner · RLSScanner
       │            AuditScanner · PasswordScanner · NetworkScanner
  ┌────┴─────┐
  │PostgreSQL│
  │Connector │              list[Finding]
  └──────────┘                   │
  ┌──────────┐                   ▼
  │  MySQL   │         AuditReport (Pydantic)
  │Connector │                   │
  └──────────┘         ┌─────────┴──────────┐
                        │                    │
                   TUI Layer             Headless
                 (Textual)             (Reporters)
```

---

## Capa TUI — Árbol de Componentes Textual

```
DBSecApp(App)                          ← Estado global reactivo
│  reactive: current_dsn
│  reactive: is_connected
│  reactive: selected_scanners
│  reactive: current_report
│  reactive: is_scanning
│
├─ MainScreen(Screen)                  ← Pantalla principal
│   │
│   ├─ Header()                        ← Título + keybindings activos
│   │
│   ├─ Horizontal()
│   │   ├─ SidebarWidget               ← Panel izquierdo (22 cols)
│   │   │   ├─ ScannerList             ← Checkboxes de scanners
│   │   │   │   └─ Checkbox × 6        
│   │   │   ├─ Separator
│   │   │   └─ ProfileList             ← Perfiles guardados
│   │   │
│   │   └─ Vertical()                  ← Panel central (1fr)
│   │       ├─ DSNInput                ← Input de conexión
│   │       ├─ FindingsTable           ← DataTable de findings
│   │       ├─ ScoreGauge              ← ProgressBar del score
│   │       └─ AIPanel                 ← Recomendaciones IA
│   │
│   └─ Footer()                        ← Keybindings visibles
│
├─ AuditScreen(Screen)                 ← Scan en progreso (pushed)
│   ├─ ProgressPanel
│   │   ├─ ProgressBar × N scanners
│   │   └─ Log (eventos del scan)
│   └─ CancelButton
│
├─ DetailScreen(Screen)                ← Modal de finding (pushed)
│   ├─ FindingHeader (check + severity)
│   ├─ DetailText (descripción completa)
│   ├─ EvidenceView (JSON raw)
│   └─ RecommendationBox + CopyButton
│
├─ ProfileScreen(Screen)               ← Gestión de perfiles (pushed)
│   ├─ ProfileList
│   └─ ProfileForm
│
└─ HistoryScreen(Screen)               ← Historial (pushed)
    ├─ AuditHistoryList
    └─ DiffView
```

---

## Flujo de Datos y Eventos

### Caso: Usuario ejecuta un audit

```
1. Usuario presiona F5
   └─ DBSecApp.action_run_audit()
   └─ Verifica is_connected = True
   └─ app.push_screen(AuditScreen())

2. AuditScreen.on_mount()
   └─ self.run_worker(_run_audit(), name="audit-worker")

3. _run_audit() [Worker thread]
   └─ AuditOrchestrator.run(dsn, scanners, progress_callback)
       └─ ConnectorFactory.from_dsn(dsn) → PostgreSQLConnector
       └─ connector.connect()
       └─ Para cada scanner:
           └─ scanner.scan() → list[Finding]
           └─ progress_callback("ssl", 17)
               └─ app.call_from_thread(
                      screen._update_progress, "ssl", 17
                  )
               └─ ProgressBar.update(progress=17)   ← UI actualizada
       └─ build_report(findings)
       └─ AIAdvisor.get_recommendations(report)
       └─ return AuditReport

4. on_worker_state_changed(is_finished)
   └─ app.current_report = event.worker.result
   └─ app.is_scanning = False
   └─ self.dismiss(report)                 ← AuditScreen se cierra

5. DBSecApp.watch_current_report(report)
   └─ MainScreen notificada via reactive
   └─ FindingsTable.findings = report.findings
   └─ ScoreGauge.score = report.summary.score
   └─ AIPanel.content = report.ai_recommendations
```

### Caso: Usuario hace click en un finding

```
1. DataTable.RowSelected  →  FindingsTable.on_data_table_row_selected()
2. FindingsTable.post_message(FindingSelected(finding))
3. MainScreen.on_findings_table_finding_selected(event)
4. app.push_screen(DetailScreen(finding=event.finding))
5. DetailScreen muestra el finding completo
6. Usuario presiona Esc → DetailScreen.dismiss()
```

### Flujo de Messages entre Widgets

```
ScannerList ─── ScannerToggled ──► MainScreen
    └─ app.selected_scanners.append/remove

ProfileList ─── ProfileSelected ──► MainScreen
    └─ app.current_dsn = profile.dsn
    └─ auto-connect trigger

DSNInput ─────── DSNChanged ──────► MainScreen
    └─ run_worker(_connect_worker)

FindingsTable ── FindingSelected ──► MainScreen
    └─ push_screen(DetailScreen)
```

---

## Decisiones de Diseño

### ¿Por qué Textual y no urwid o curses?

Textual es el único framework TUI Python moderno con: modelo de componentes reactivos
(similar a React/Vue), CSS para estilos, async nativo, integración directa con Rich, y
testing via snapshots. urwid y curses son significativamente más verbosos y no ofrecen
abstracciones equivalentes. Textual es del mismo equipo que Rich (Textualize), que ya
está en el stack.

### ¿Por qué Workers en lugar de async directo?

Textual's main loop es async pero las librerías de BD (psycopg2, mysql-connector)
son **síncronas**. `asyncio.to_thread()` delega la llamada bloqueante al thread pool
sin congelar el event loop. `run_worker()` de Textual envuelve esto con manejo
automático de cancelación, notificación de estado, y acceso al resultado.

### ¿Por qué estado global en DBSecApp y no en screens?

Las screens son efímeras — se pushean y se poppean. El estado que debe persistir
entre navegaciones (DSN activo, report actual, scanners seleccionados) vive en
`DBSecApp` que es el único objeto con vida igual a la sesión. Los reactives de App
fluyen hacia abajo a las screens que los consumen.

### ¿Por qué mantener Typer para el modo headless?

Textual no se puede usar en un pipeline CI/CD sin terminal interactiva. El modo
headless con Typer + Reporters (JSON, HTML) permite usar DBSec como step de
validación en GitHub Actions / GitLab CI sin cambiar la lógica de los scanners.
La misma `AuditOrchestrator` sirve para ambos modos.

### ¿Por qué Messages y no callbacks directos entre widgets?

Los Messages desacoplan el emisor del receptor. Un widget puede postear un mensaje
sin saber quién lo va a escuchar. Esto permite: testear widgets en aislamiento,
reorganizar el árbol sin reescribir referencias, y múltiples listeners del mismo
mensaje.

---

## Separación de Capas — Regla de Dependencias

```
models/       ← Sin dependencias externas del proyecto
connectors/   ← Solo importa models/
scanners/     ← Solo importa models/, connectors/
orchestrator  ← Importa connectors/, scanners/, models/, ai/
ai/           ← Solo importa models/
reporters/    ← Importa models/ (para serializar AuditReport)

tui/          ← Importa orchestrator, models, config
              ← NUNCA importado por capas de dominio

cli/          ← Importa orchestrator, reporters, config
              ← NUNCA importado por capas de dominio
```

Esta separación garantiza que los scanners y connectors son testeables sin levantar
ningún componente de Textual.

---

## Testing de la TUI

Textual provee `AppTest` para tests programáticos sin terminal real:

```python
# tests/test_tui/test_main_screen.py

async def test_audit_updates_findings():
    app = DBSecApp()
    async with app.run_test() as pilot:
        # Simular conexión
        app.current_dsn = "postgresql://..."
        app.is_connected = True

        # Simular report
        app.current_report = make_sample_report()
        await pilot.pause()

        # Verificar que la tabla se actualizó
        table = app.query_one(FindingsTable)
        assert len(table.findings) > 0
        assert app.query_one(DataTable).row_count > 0
```

**Snapshot tests** — para regresiones visuales:

```bash
# Generar snapshots iniciales
pytest tests/test_tui/ --snapshot-update

# Verificar en CI
pytest tests/test_tui/
```
