# src/dbsec/ai/advisor.py

import os

from ..models.report import AuditReport
from ..models.enums import Status


_SYSTEM_PROMPT = """\
Eres un experto en seguridad de bases de datos. Se te proporciona el resultado
de una auditoría de seguridad de una base de datos (PostgreSQL o MySQL).

Tu tarea es generar recomendaciones priorizadas y accionables en español,
dirigidas al equipo de operaciones de base de datos.

Formato de respuesta:
- Máximo 5 recomendaciones, ordenadas por prioridad (crítico primero).
- Cada recomendación en una sola línea, concisa (máx. 120 caracteres).
- Prefijo de severidad: [CRÍTICO], [ALTO], [MEDIO], [BAJO].
- Sin markdown adicional — solo texto plano con saltos de línea.
- Si no hay findings accionables, responder: "Sin hallazgos críticos. La configuración actual cumple los estándares de seguridad revisados."
"""


class AIAdvisor:
    """
    Genera recomendaciones de seguridad usando la API de Claude (Anthropic).

    Importa el SDK de Anthropic de forma lazy para no penalizar el startup
    si la API key no está configurada.

    Reglas:
    - get_recommendations() NUNCA propaga excepciones — retorna "" en caso de fallo.
    - Solo importa modelos/ — no importa nada de tui/.
    - Usa solo findings FAIL/WARN para el prompt.
    """

    def __init__(
        self,
        model: str = "claude-opus-4-6",
        max_tokens: int = 1024,
        api_key: str | None = None,
    ) -> None:
        self._model      = model
        self._max_tokens = max_tokens
        self._api_key    = api_key or os.environ.get("ANTHROPIC_API_KEY", "")

    # ── API pública ───────────────────────────────────────────────────────────

    def get_recommendations(self, report: AuditReport) -> str:
        """
        Genera recomendaciones de seguridad para el reporte dado.

        Args:
            report: AuditReport con los findings del scan.

        Returns:
            Texto con recomendaciones, o "" si no hay API key o el llamado falla.
        """
        try:
            return self._call_api(report)
        except Exception:
            return ""

    # ── Internos ──────────────────────────────────────────────────────────────

    def _call_api(self, report: AuditReport) -> str:
        if not self._api_key:
            return ""

        actionable = [
            f for f in report.findings
            if f.status in (Status.FAIL, Status.WARN)
        ]
        if not actionable:
            return ""

        try:
            import anthropic  # lazy import
        except ImportError:
            return ""

        client = anthropic.Anthropic(api_key=self._api_key)
        user_message = self._build_prompt(report, actionable)

        message = client.messages.create(
            model=self._model,
            max_tokens=self._max_tokens,
            system=_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_message}],
        )
        return message.content[0].text.strip() if message.content else ""

    def _build_prompt(self, report: AuditReport, actionable: list) -> str:
        meta = report.meta
        summary = report.summary
        lines = [
            f"Motor: {meta.engine} {meta.version}",
            f"Host: {meta.host}  Base de datos: {meta.database}",
            f"Score de seguridad: {summary.score}/100",
            f"CRITICAL={summary.critical}  HIGH={summary.high}  "
            f"MEDIUM={summary.medium}  LOW={summary.low}",
            "",
            "Findings que requieren acción:",
        ]
        for f in actionable[:20]:          # limitar para no exceder contexto
            lines.append(
                f"  [{f.status.value}] [{f.severity.value}] "
                f"{f.scanner}/{f.check}: {f.detail[:120]}"
            )
        if report.ai_recommendations:
            lines += ["", "Contexto adicional:", report.ai_recommendations[:500]]

        return "\n".join(lines)
