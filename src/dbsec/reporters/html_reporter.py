# src/dbsec/reporters/html_reporter.py

from .base import AbstractReporter
from ..models.report import AuditReport
from ..models.enums import Severity, Status

# ── Paleta de colores por severidad ──────────────────────────────────────────
_SEV_COLOR: dict[str, str] = {
    "CRITICAL": "#ff3b5c",
    "HIGH":     "#ff8c00",
    "MEDIUM":   "#ffb700",
    "LOW":      "#4fc3f7",
    "INFO":     "#888888",
}

_STATUS_ICON: dict[str, tuple[str, str]] = {
    "PASS": ("✓", "#00ff9d"),
    "FAIL": ("✗", "#ff3b5c"),
    "WARN": ("!", "#ffb700"),
    "SKIP": ("–", "#888888"),
}

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>DBSec Audit Report — {engine} {host}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: 'Segoe UI', system-ui, sans-serif;
      background: #0d1117; color: #c9d1d9; line-height: 1.6;
    }}
    header {{
      background: #161b22; border-bottom: 1px solid #30363d;
      padding: 24px 40px; display: flex; align-items: center; gap: 16px;
    }}
    header h1 {{ font-size: 1.5rem; color: #00ff9d; }}
    header p  {{ color: #8b949e; font-size: 0.9rem; }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 32px 40px; }}
    /* Score */
    .score-card {{
      background: #161b22; border: 1px solid #30363d; border-radius: 8px;
      padding: 24px; margin-bottom: 24px; display: flex;
      align-items: center; gap: 32px;
    }}
    .score-value {{
      font-size: 3rem; font-weight: bold; color: {score_color};
      min-width: 90px; text-align: center;
    }}
    .score-label {{ color: #8b949e; font-size: 0.85rem; }}
    .badges {{ display: flex; gap: 12px; flex-wrap: wrap; }}
    .badge {{
      border-radius: 4px; padding: 4px 12px; font-size: 0.8rem;
      font-weight: bold; color: #0d1117;
    }}
    /* Meta */
    .meta-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(200px,1fr));
      gap: 12px; background: #161b22; border: 1px solid #30363d;
      border-radius: 8px; padding: 20px; margin-bottom: 24px;
    }}
    .meta-item .label {{ color: #8b949e; font-size: 0.75rem; text-transform: uppercase; }}
    .meta-item .value {{ color: #c9d1d9; font-size: 0.9rem; }}
    /* Findings */
    .section-title {{
      font-size: 1.1rem; color: #c9d1d9; margin-bottom: 12px;
      border-bottom: 1px solid #30363d; padding-bottom: 8px;
    }}
    table {{
      width: 100%; border-collapse: collapse; font-size: 0.875rem;
      background: #161b22; border-radius: 8px; overflow: hidden;
      border: 1px solid #30363d; margin-bottom: 32px;
    }}
    th {{
      background: #21262d; color: #8b949e; text-align: left;
      padding: 10px 14px; font-weight: 600; font-size: 0.75rem;
      text-transform: uppercase; letter-spacing: 0.05em;
    }}
    td {{ padding: 10px 14px; border-top: 1px solid #21262d; vertical-align: top; }}
    tr:hover td {{ background: #1c2128; }}
    .status-icon {{ font-weight: bold; }}
    .detail {{ color: #8b949e; font-size: 0.82rem; }}
    .recommendation {{
      color: #58a6ff; font-size: 0.82rem; margin-top: 4px;
      font-style: italic;
    }}
    /* AI panel */
    .ai-panel {{
      background: #161b22; border: 1px solid #30363d; border-left: 4px solid #ffb700;
      border-radius: 0 8px 8px 0; padding: 20px; margin-bottom: 32px;
    }}
    .ai-panel h3 {{ color: #ffb700; margin-bottom: 12px; }}
    .ai-panel pre {{
      white-space: pre-wrap; font-family: inherit; color: #c9d1d9;
      font-size: 0.875rem; line-height: 1.7;
    }}
    footer {{
      text-align: center; color: #484f58; font-size: 0.8rem;
      padding: 24px; border-top: 1px solid #21262d;
    }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>DBSec Audit Report</h1>
      <p>{engine} {version} &mdash; {host} &mdash; {timestamp}</p>
    </div>
  </header>
  <div class="container">

    <!-- Score -->
    <div class="score-card">
      <div>
        <div class="score-label">SECURITY SCORE</div>
        <div class="score-value">{score}/100</div>
      </div>
      <div class="badges">{badges}</div>
    </div>

    <!-- Meta -->
    <div class="meta-grid">
      <div class="meta-item"><div class="label">Motor</div><div class="value">{engine} {version}</div></div>
      <div class="meta-item"><div class="label">Host</div><div class="value">{host}</div></div>
      <div class="meta-item"><div class="label">Base de datos</div><div class="value">{database}</div></div>
      <div class="meta-item"><div class="label">Usuario</div><div class="value">{user}</div></div>
      <div class="meta-item"><div class="label">Duración</div><div class="value">{duration_ms} ms</div></div>
      <div class="meta-item"><div class="label">DSN</div><div class="value">{dsn_masked}</div></div>
    </div>

    <!-- AI Recommendations -->
    {ai_section}

    <!-- Findings -->
    <div class="section-title">Findings ({total_findings})</div>
    <table>
      <thead>
        <tr>
          <th>Estado</th>
          <th>Severidad</th>
          <th>Scanner</th>
          <th>Check / Detalle</th>
        </tr>
      </thead>
      <tbody>
        {findings_rows}
      </tbody>
    </table>
  </div>
  <footer>Generado por DBSec CLI &mdash; {timestamp}</footer>
</body>
</html>
"""

_FINDING_ROW = """\
<tr>
  <td><span class="status-icon" style="color:{status_color}">{status_icon} {status}</span></td>
  <td><span style="color:{sev_color};font-weight:bold">{severity}</span></td>
  <td><code>{scanner}</code></td>
  <td>
    <strong>{check}</strong>
    <div class="detail">{detail}</div>
    {rec_html}
  </td>
</tr>"""

_REC_HTML = '<div class="recommendation">&#9658; {rec}</div>'

_AI_SECTION = """\
<div class="ai-panel">
  <h3>Recomendaciones IA (Claude)</h3>
  <pre>{ai_text}</pre>
</div>"""

_BADGE_HTML = '<span class="badge" style="background:{color}">{count} {label}</span>'


class HTMLReporter(AbstractReporter):
    """
    Exporta el AuditReport a un archivo HTML autocontenido con estilos inline.

    No requiere dependencias externas en tiempo de ejecución (Jinja2 opcional).
    Genera un único archivo .html listo para abrir en el navegador.
    """

    def to_string(self, report: AuditReport) -> str:
        """Renderiza el reporte a HTML."""
        score = report.summary.score
        score_color = self._score_color(score)

        badges = self._render_badges(report)
        findings_rows = "\n".join(self._render_finding(f) for f in report.findings)
        ai_section = (
            _AI_SECTION.format(ai_text=self._escape(report.ai_recommendations))
            if report.ai_recommendations.strip()
            else ""
        )

        return _HTML_TEMPLATE.format(
            engine       = self._escape(report.meta.engine),
            version      = self._escape(report.meta.version),
            host         = self._escape(report.meta.host),
            database     = self._escape(report.meta.database),
            user         = self._escape(report.meta.user),
            dsn_masked   = self._escape(report.meta.dsn_masked),
            timestamp    = report.meta.timestamp.strftime("%Y-%m-%d %H:%M UTC"),
            duration_ms  = report.meta.scan_duration_ms,
            score        = score,
            score_color  = score_color,
            badges       = badges,
            ai_section   = ai_section,
            total_findings = len(report.findings),
            findings_rows  = findings_rows,
        )

    # ── Internos ──────────────────────────────────────────────────────────────

    def _render_finding(self, f) -> str:
        icon, status_color = _STATUS_ICON.get(f.status.value, ("?", "#888888"))
        sev_color = _SEV_COLOR.get(f.severity.value, "#888888")
        rec_html = (
            _REC_HTML.format(rec=self._escape(f.recommendation))
            if f.recommendation else ""
        )
        return _FINDING_ROW.format(
            status_icon  = icon,
            status_color = status_color,
            status       = f.status.value,
            sev_color    = sev_color,
            severity     = f.severity.value,
            scanner      = self._escape(f.scanner),
            check        = self._escape(f.check),
            detail       = self._escape(f.detail),
            rec_html     = rec_html,
        )

    def _render_badges(self, report: AuditReport) -> str:
        s = report.summary
        parts = []
        if s.critical:
            parts.append(_BADGE_HTML.format(color=_SEV_COLOR["CRITICAL"], count=s.critical, label="CRITICAL"))
        if s.high:
            parts.append(_BADGE_HTML.format(color=_SEV_COLOR["HIGH"],     count=s.high,     label="HIGH"))
        if s.medium:
            parts.append(_BADGE_HTML.format(color=_SEV_COLOR["MEDIUM"],   count=s.medium,   label="MEDIUM"))
        if s.low:
            parts.append(_BADGE_HTML.format(color=_SEV_COLOR["LOW"],      count=s.low,      label="LOW"))
        parts.append(_BADGE_HTML.format(color="#2ea043", count=s.pass_count, label="PASS"))
        return "".join(parts)

    @staticmethod
    def _score_color(score: int) -> str:
        if score >= 80:
            return "#00ff9d"
        if score >= 50:
            return "#ffb700"
        return "#ff3b5c"

    @staticmethod
    def _escape(text: str) -> str:
        return (
            text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )
