# DBSec CLI — Database Security Audit Tool

> Herramienta TUI (Terminal User Interface) para auditoría de políticas de seguridad en bases de datos relacionales.  
> Soporta PostgreSQL y MySQL. Interfaz interactiva con Textual. Análisis asistido por IA (Claude API).

```
┌─ DBSec ──────────────────────────────────────────────────────────────────┐
│  postgresql://prod-db:5432/app                          [● Connected]    │
├───────────────┬──────────────────────────────────────────────────────────┤
│  SCANNERS     │   FINDINGS                                               │
│  ──────────   │   ┌──────────────────────────────────────────────────┐   │
│  ☑ ssl        │   │ ✗ SSL requerido            HIGH     ssl          │   │
│  ☑ privs      │   │ ✗ BYPASSRLS en roles       CRITICAL rls          │   │
│  ☑ rls        │   │ ✓ SSL habilitado            INFO     ssl          │   │
│  ☑ audit      │   │ ! Contraseña MD5 activa     HIGH     password     │   │
│  ☑ password   │   └──────────────────────────────────────────────────┘   │
│  ☑ network    │                                                           │
│               │   Score: 62/100   1 CRITICAL   3 HIGH   2 MEDIUM         │
│  PROFILES     │                                                           │
│  > prod       ├──────────────────────────────────────────────────────────┤
│    staging    │   AI › Prioridad: revocar BYPASSRLS en rol 'reporting'.   │
│    local      │   Reemplazar autenticación MD5 por scram-sha-256.         │
├───────────────┴──────────────────────────────────────────────────────────┤
│  postgresql://auditor@prod-db:5432/app         [F5 Audit]  [F8 Export]   │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Tabla de Contenido

- [Descripción General](#descripción-general)
- [Características](#características)
- [Arquitectura](#arquitectura)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Modos de Uso](#modos-de-uso)
- [Navegación TUI](#navegación-tui)
- [Pantallas](#pantallas)
- [Scanners Disponibles](#scanners-disponibles)
- [Configuración](#configuración)
- [Modo Headless (CI/CD)](#modo-headless-cicd)
- [Estructura del Proyecto](#estructura-del-proyecto)
- [Desarrollo](#desarrollo)
- [Roadmap](#roadmap)

---

## Descripción General

**DBSec CLI** es una herramienta de auditoría de seguridad para bases de datos con interfaz
TUI interactiva. Permite conectarse a bases de datos PostgreSQL o MySQL y detectar
configuraciones inseguras en cuatro capas críticas — transporte, autenticación,
autorización y auditoría — antes de establecer integraciones con servicios de terceros.

La interfaz TUI (construida con **Textual**) ofrece navegación con teclado, actualización
en tiempo real durante el scan, y visualización rica de findings con badges de severidad.
Para pipelines CI/CD existe un modo headless sin TUI que emite JSON y exit codes estándar.

---

## Características

- ✅ TUI interactiva con Textual — navegación completa por teclado
- ✅ Soporte PostgreSQL (v12+) y MySQL (v8+)
- ✅ 6 scanners de seguridad especializados con ejecución async
- ✅ Progreso en tiempo real durante el scan (Worker threads)
- ✅ Análisis asistido por IA (Claude API) con panel dedicado
- ✅ Exportación a JSON y HTML desde la TUI
- ✅ Perfiles de conexión guardados (`~/.dbsec/profiles.toml`)
- ✅ Historial de auditorías navegable
- ✅ Modo headless para CI/CD (sin TUI, exit codes estándar)
- ✅ Tema dark/light switchable con `Ctrl+T`

---

## Arquitectura

```
┌─────────────────────────────────────────────────────────────────┐
│                    Entry Points                                  │
│                                                                 │
│   dbsec              dbsec audit <DSN>      dbsec --help        │
│   (TUI mode)         (headless mode)        (Typer CLI)         │
└────────┬─────────────────────┬───────────────────────────────────┘
         │                     │
         ▼                     ▼
┌─────────────────┐   ┌─────────────────────────────────────────┐
│  Textual TUI    │   │         Typer Headless CLI               │
│                 │   │   (mismo AuditOrchestrator, sin TUI)     │
│  DBSecApp(App)  │   └─────────────────────────────────────────┘
│  ┌───────────┐  │
│  │ Screens   │  │
│  │ Widgets   │  │───► AuditOrchestrator
│  │ Workers   │  │           │
│  └───────────┘  │    ┌──────┴──────┐
└─────────────────┘    │             │
                       ▼             ▼
               ConnectorFactory   Scanner Pipeline
               PostgreSQL/MySQL   SSLScanner · PrivsScanner
                                  RLSScanner · AuditScanner
                                  PasswordScanner · NetworkScanner
                                        │
                                        ▼
                                  AuditReport (Pydantic)
                                        │
                                  AIAdvisor (Claude API)
```

> Documentación detallada: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

---

## Requisitos

| Dependencia              | Versión mínima | Propósito                        |
|--------------------------|----------------|----------------------------------|
| Python                   | 3.11+          | Runtime principal                |
| textual                  | 0.61+          | Framework TUI                    |
| psycopg2-binary          | 2.9+           | Driver PostgreSQL                |
| mysql-connector-python   | 8.0+           | Driver MySQL                     |
| typer[all]               | 0.12+          | CLI headless y entry points      |
| rich                     | 13+            | Integrado con Textual            |
| pydantic                 | 2+             | Modelos y validación             |
| anthropic                | 0.25+          | Claude API client                |
| cryptography             | 42+            | Análisis de certificados SSL     |
| jinja2                   | 3.1+           | Templates HTML para exportación  |

---

## Instalación

### Desde PyPI

```bash
pip install dbsec-cli
```

### Desde código fuente

```bash
git clone https://github.com/tu-org/dbsec-cli
cd dbsec-cli
pip install -e ".[dev]"
```

### Variables de entorno

```bash
export ANTHROPIC_API_KEY="sk-ant-..."       # Requerida para análisis IA
export DBSEC_DEFAULT_DSN="postgresql://..." # DSN por defecto (opcional)
```

---

## Modos de Uso

### Modo TUI (interactivo)

```bash
dbsec                                    # Abre TUI, sin conexión previa
dbsec connect postgresql://user:pass@host:5432/db   # Abre TUI conectado
```

### Modo Headless (CI/CD)

```bash
# Auditoría completa, salida JSON
dbsec audit postgresql://... --format json --output report.json

# Falla con exit code 1 si hay findings CRITICAL
dbsec audit postgresql://... --fail-on critical

# Scanners específicos
dbsec audit postgresql://... --scanners ssl,privs,password
```

---

## Navegación TUI

### Keybindings globales

| Tecla         | Acción                              |
|---------------|-------------------------------------|
| `F1`          | Pantalla principal / Home           |
| `F2`          | Historial de auditorías             |
| `F3`          | Gestión de perfiles                 |
| `F5`          | Iniciar auditoría                   |
| `F8`          | Exportar reporte (JSON/HTML)        |
| `Ctrl+C`      | Cancelar scan en progreso           |
| `Ctrl+T`      | Toggle tema dark/light              |
| `Ctrl+Q`      | Salir                               |
| `Tab`         | Navegar entre paneles               |
| `Shift+Tab`   | Navegar hacia atrás                 |
| `?`           | Mostrar ayuda de keybindings        |

### Navegación en tablas de findings

| Tecla         | Acción                              |
|---------------|-------------------------------------|
| `↑` / `↓`     | Navegar filas                       |
| `Enter`       | Ver detalle del finding             |
| `f`           | Filtrar por severidad               |
| `s`           | Ordenar por columna                 |
| `/`           | Buscar en findings                  |
| `Esc`         | Cerrar modal de detalle             |

---

## Pantallas

### `MainScreen` — Pantalla principal

Layout de 3 paneles:
- **Sidebar izquierdo**: lista de scanners con checkboxes + perfiles guardados
- **Panel central**: tabla de findings con badges de severidad + score gauge
- **Panel inferior**: input de DSN + barra de estado + botones de acción

### `AuditScreen` — Scan en progreso

Reemplaza el panel central durante el scan activo:
- Barra de progreso por scanner (actualización en tiempo real via `Worker`)
- Log de eventos del scan
- Botón de cancelación

### `DetailScreen` — Modal de detalle de finding

Se abre al hacer Enter sobre un finding:
- Descripción completa del check
- Evidencia técnica raw (JSON formateado)
- Recomendación de corrección
- Comandos de corrección copiables

### `ProfileScreen` — Gestión de perfiles

- Lista de perfiles guardados con motor y host
- Formulario de nuevo perfil
- Test de conectividad desde la TUI

### `HistoryScreen` — Historial

- Lista de auditorías previas ordenadas por fecha
- Score y conteo de findings por severidad
- Diff entre dos auditorías seleccionadas

---

## Scanners Disponibles

| Scanner    | Descripción                              | Motores     |
|------------|------------------------------------------|-------------|
| `ssl`      | Cifrado TLS en tránsito                  | PG, MySQL   |
| `privs`    | Privilegios excesivos y roles            | PG, MySQL   |
| `rls`      | Row Level Security coverage              | PG only     |
| `audit`    | Logging y extensiones de auditoría       | PG, MySQL   |
| `password` | Política y cifrado de contraseñas        | PG, MySQL   |
| `network`  | Restricciones de host y red              | PG, MySQL   |

---

## Configuración

Archivo: `~/.dbsec/config.toml`

```toml
[defaults]
theme = "dark"              # dark | light
fail_on = "critical"        # Para modo headless
ai_recommendations = true
timeout = 10

[tui]
refresh_rate = 8            # FPS del panel de progreso
show_raw_evidence = false   # Mostrar evidencia raw por defecto

[ai]
model = "claude-opus-4-5"
max_tokens = 1024

[profiles.prod]
dsn = "postgresql://auditor:***@prod-db:5432/app"

[profiles.staging]
dsn = "mysql://auditor:***@staging-db:3306/app"
```

---

## Modo Headless (CI/CD)

El subcomando `audit` funciona sin TUI para integraciones en pipelines:

```bash
# GitHub Actions / GitLab CI
- name: Audit database security
  run: |
    dbsec audit ${{ secrets.DB_DSN }} \
      --format json \
      --output audit-report.json \
      --fail-on critical
  env:
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

**Exit codes:**

| Código | Condición                                    |
|--------|----------------------------------------------|
| `0`    | Sin findings en el nivel `--fail-on`         |
| `1`    | Findings encontrados en el nivel `--fail-on` |
| `2`    | Error de conexión a la base de datos         |
| `3`    | DSN inválido o motor no soportado            |
| `4`    | Error de escritura del archivo de salida     |

---

## Estructura del Proyecto

```
dbsec-cli/
├── CLAUDE.md
├── README.md
├── pyproject.toml
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SCANNERS_SPEC.md
│   ├── API_REFERENCE.md
│   └── skills/
│       ├── SCANNER_SKILL.md
│       ├── CONNECTOR_SKILL.md
│       ├── WIDGET_SKILL.md
│       └── SCREEN_SKILL.md
│
└── src/dbsec/
    ├── main.py                  # Entry point: TUI o headless
    ├── cli/                     # Typer — subcomandos headless
    ├── tui/                     # Textual — interfaz interactiva
    │   ├── app.py
    │   ├── screens/
    │   ├── widgets/
    │   └── dbsec.tcss
    ├── connectors/
    ├── scanners/
    ├── models/
    ├── reporters/
    ├── ai/
    └── orchestrator.py
```

---

## Desarrollo

```bash
# Setup
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Ejecutar TUI en modo desarrollo (hot reload)
textual run --dev src/dbsec/tui/app.py

# Ejecutar consola de Textual (inspector de widgets)
textual console

# Tests
pytest tests/ -v

# Snapshot tests de la TUI
pytest tests/test_tui/ --snapshot-update
```

> Guía completa de desarrollo con IA: [`CLAUDE.md`](CLAUDE.md)

---

## Roadmap

- **v1.0** — TUI completa + 6 scanners + PG/MySQL + exportación JSON/HTML
- **v1.1** — Historial + diff entre auditorías + ProfileScreen
- **v1.2** — Plugin system para scanners custom
- **v1.3** — Soporte SQLite + MSSQL
- **v2.0** — Multi-host audit en paralelo desde la TUI

---

## Licencia

MIT © 2025
