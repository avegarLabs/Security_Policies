---
name: scanner
description: >
  Usar cuando se necesita implementar un nuevo scanner de seguridad para DBSec CLI.
  Los scanners son independientes de Textual — producen list[Finding] y no conocen
  la TUI. Aplica también para agregar checks a un scanner existente o agregar
  soporte a un nuevo motor.
  Trigger phrases: "nuevo scanner", "agregar check", "implementar auditoría de X",
  "soporte para Y en el scanner Z".
---

# SKILL: Implementar un Scanner de Seguridad

> Los scanners NO conocen Textual. Son clases Python puras que reciben un
> conector y retornan `list[Finding]`. El progreso se comunica mediante
> un `progress_callback` inyectado por el `AuditOrchestrator`.

---

## Contrato obligatorio

```python
class AbstractScanner(ABC):
    NAME:              str
    DISPLAY_NAME:      str
    DESCRIPTION:       str
    SUPPORTED_ENGINES: tuple[str, ...] = ("postgresql", "mysql")

    def __init__(self, connector: AbstractConnector) -> None: ...

    def scan(self) -> list[Finding]:
        """
        Ejecutar todos los checks.
        NUNCA lanza excepciones — errores se convierten en Finding(SKIP).
        NUNCA importa ni usa Textual.
        Retorna lista vacía si no hay checks aplicables.
        """
```

---

## Plantilla de implementación

```python
# src/dbsec/scanners/{name}_scanner.py

from .base import AbstractScanner
from ..models.finding import Finding, Severity, Status, Category


class {Name}Scanner(AbstractScanner):
    """
    {Descripción en una línea}.

    Permisos requeridos:
        PostgreSQL: {permisos}
        MySQL:      {permisos}

    Checks:
        - {check 1}: {descripción}
        - {check 2}: {descripción}
    """

    NAME              = "{name}"
    DISPLAY_NAME      = "{Nombre Legible}"
    DESCRIPTION       = "{Una línea}"
    SUPPORTED_ENGINES = ("postgresql", "mysql")

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        if self._engine == "postgresql":
            findings += self._check_pg_{check_1}()
            findings += self._check_pg_{check_2}()
        elif self._engine == "mysql":
            findings += self._check_mysql_{check_1}()
            findings += self._check_mysql_{check_2}()
        return findings

    def _check_pg_{check_1}(self) -> list[Finding]:
        try:
            row = self.connector.fetch_one("{QUERY SQL}")
            is_ok = {condición}
            return [Finding(
                scanner=self.NAME,
                category=Category.{CATEGORY},
                check="{descripción corta para la TUI}",
                status=Status.PASS if is_ok else Status.FAIL,
                severity=Severity.INFO if is_ok else Severity.{SEVERITY},
                detail="{mensaje técnico con el valor}",
                recommendation="{acción correctiva}" if not is_ok else "",
                raw_evidence=dict(row) if row else {},
            )]
        except Exception as e:
            return [self._skip("{descripción check}", f"Sin permisos: {e}")]
```

**Registrar en `registry.py`:**
```python
from .{name}_scanner import {Name}Scanner
SCANNER_REGISTRY["{name}"] = {Name}Scanner
```

**Reglas críticas:**
- Un método `_check_{engine}_{nombre}()` por check
- Errores de permisos → `self._skip()`, nunca propagar excepción
- Solo queries SELECT / SHOW — nunca DML/DDL
- `raw_evidence` siempre incluida para debugging en DetailScreen
- No importar nada de `dbsec.tui`

---

## SQL de referencia por motor

Ver `docs/SCANNERS_SPEC.md` para el catálogo completo de queries por scanner y motor.

---

## Checklist

- [ ] Hereda `AbstractScanner`, `NAME`/`DISPLAY_NAME`/`DESCRIPTION`/`SUPPORTED_ENGINES` definidos
- [ ] `scan()` hace dispatch por `self._engine`
- [ ] Cada check en método `_check_{engine}_{nombre}()`
- [ ] Errores → `_skip()` (no excepción)
- [ ] `raw_evidence` no vacío en findings FAIL/WARN
- [ ] `recommendation` no vacío en findings FAIL/WARN
- [ ] Registrado en `SCANNER_REGISTRY`
- [ ] Test PASS, FAIL, y error de permisos
- [ ] Sin imports de `dbsec.tui`
