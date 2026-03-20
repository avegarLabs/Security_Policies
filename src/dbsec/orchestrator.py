# src/dbsec/orchestrator.py

import time
from typing import Callable

from .connectors.factory import ConnectorFactory
from .connectors.base import AbstractConnector
from .scanners.registry import SCANNER_REGISTRY, SCANNER_DISPLAY_ORDER
from .models.report import AuditReport, AuditMeta, AuditSummary
from .models.enums import Severity, Status
from .ai.advisor import AIAdvisor


class AuditOrchestrator:
    """
    Coordina la ejecución completa de una auditoría de seguridad.

    Flujo:
        1. ConnectorFactory.from_dsn(dsn)  →  AbstractConnector
        2. connector.connect()
        3. Instanciar scanners del SCANNER_REGISTRY (o subset)
        4. scanner.scan() → list[Finding]  (con progress_callback por scanner)
        5. Construir AuditReport (Pydantic, summary auto-calculado)
        6. AIAdvisor.get_recommendations(report)  (opcional)
        7. connector.disconnect()
        8. Retornar AuditReport

    Uso en la TUI (dentro de un Worker):
        report = await asyncio.to_thread(
            orchestrator.run,
            dsn=self.app.current_dsn,
            scanner_names=self.app.selected_scanners,
            progress_callback=on_progress,
        )

    Uso en headless (CLI directo):
        report = orchestrator.run(dsn=dsn, with_ai=True)
    """

    def run(
        self,
        dsn: str,
        scanner_names: list[str] | None = None,
        with_ai: bool = True,
        progress_callback: Callable[[str, int], None] | None = None,
        timeout: int = 10,
        ai_model: str = "claude-opus-4-6",
        ai_max_tokens: int = 1024,
    ) -> AuditReport:
        """
        Ejecuta la auditoría completa de forma síncrona.

        Args:
            dsn:               Connection string.
            scanner_names:     Lista de NAME de scanners a ejecutar.
                               None = todos los scanners del registry.
            with_ai:           Si True, llama a Claude API para recomendaciones.
            progress_callback: Callable(scanner_display_name, percent_0_100).
                               Llamada desde el thread del worker —
                               usar call_from_thread() para actualizar la TUI.
            timeout:           Segundos para establecer la conexión.
            ai_model:          Modelo Claude a usar para recomendaciones.
            ai_max_tokens:     Máximo de tokens en la respuesta IA.

        Returns:
            AuditReport con todos los findings y summary calculado.

        Raises:
            ConnectionError: Si no se puede conectar a la BD.
            ValueError:      Si el DSN es inválido o el motor no está soportado.
        """
        start_ms = int(time.monotonic() * 1000)

        # 1. Conectar
        connector = ConnectorFactory.from_dsn(dsn, timeout=timeout)
        connector.connect()

        try:
            # 2. Resolver lista de scanners en el orden canónico
            names_to_run = self._resolve_scanner_names(scanner_names)

            # 3. Recolectar findings de cada scanner
            all_findings = []
            total = len(names_to_run)

            for idx, name in enumerate(names_to_run):
                scanner_cls = SCANNER_REGISTRY[name]

                # Callback de progreso global (porcentaje de scanners completados)
                def make_scanner_cb(
                    scanner_idx: int,
                    total_scanners: int,
                    outer_cb: Callable[[str, int], None] | None,
                ) -> Callable[[str, int], None] | None:
                    if outer_cb is None:
                        return None
                    def cb(display_name: str, pct: int) -> None:
                        # Interpolar progreso del scanner actual en el progreso global
                        base    = int(scanner_idx / total_scanners * 100)
                        portion = int(pct / total_scanners)
                        outer_cb(display_name, min(base + portion, 99))
                    return cb

                scanner_cb = make_scanner_cb(idx, total, progress_callback)
                scanner    = scanner_cls(connector=connector, progress_callback=scanner_cb)
                findings   = scanner.scan()
                all_findings.extend(findings)

            # 4. Construir metadatos
            duration_ms = int(time.monotonic() * 1000) - start_ms
            meta = AuditMeta(
                engine           = self._engine_display(connector),
                version          = connector.get_server_version(),
                host             = self._host_from_dsn(dsn),
                database         = self._database_from_dsn(dsn),
                user             = self._user_from_dsn(dsn),
                dsn_masked       = connector._mask_dsn(),
                scan_duration_ms = duration_ms,
            )

            # 5. Construir reporte (summary se calcula automáticamente)
            report = AuditReport(
                meta=meta,
                findings=all_findings,
            )

        finally:
            connector.disconnect()

        # 6. Recomendaciones IA (fuera de la conexión BD)
        if with_ai:
            if progress_callback:
                progress_callback("IA (Claude)", 99)
            advisor = AIAdvisor(model=ai_model, max_tokens=ai_max_tokens)
            report.ai_recommendations = advisor.get_recommendations(report)

        if progress_callback:
            progress_callback("Completado", 100)

        return report

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _resolve_scanner_names(self, names: list[str] | None) -> list[str]:
        """
        Retorna la lista de nombres de scanner en el orden canónico.
        Si names es None, incluye todos los del registry.
        Filtra nombres inválidos silenciosamente.
        """
        available = set(SCANNER_REGISTRY.keys())
        if names is None:
            candidates = SCANNER_DISPLAY_ORDER
        else:
            candidates = [n for n in names if n in available]
            if not candidates:
                candidates = SCANNER_DISPLAY_ORDER  # fallback: todos

        # Mantener el orden canónico para los elegidos
        ordered = [n for n in SCANNER_DISPLAY_ORDER if n in candidates]
        # Añadir al final los que no están en el orden canónico
        for n in candidates:
            if n not in ordered:
                ordered.append(n)
        return ordered

    @staticmethod
    def _engine_display(connector: AbstractConnector) -> str:
        engine = connector.get_engine_type()
        return {"postgresql": "PostgreSQL", "mysql": "MySQL"}.get(engine, engine.capitalize())

    @staticmethod
    def _host_from_dsn(dsn: str) -> str:
        from urllib.parse import urlparse
        try:
            parsed = urlparse(dsn)
            host = parsed.hostname or "unknown"
            port = parsed.port
            return f"{host}:{port}" if port else host
        except Exception:
            return "unknown"

    @staticmethod
    def _database_from_dsn(dsn: str) -> str:
        from urllib.parse import urlparse
        try:
            return urlparse(dsn).path.lstrip("/") or "unknown"
        except Exception:
            return "unknown"

    @staticmethod
    def _user_from_dsn(dsn: str) -> str:
        from urllib.parse import urlparse, unquote
        try:
            return unquote(urlparse(dsn).username or "unknown")
        except Exception:
            return "unknown"
