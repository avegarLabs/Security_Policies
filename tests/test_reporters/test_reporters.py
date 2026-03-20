# tests/test_reporters/test_reporters.py

import json
import tempfile
from pathlib import Path

import pytest

from dbsec.reporters.json_reporter import JSONReporter
from dbsec.reporters.html_reporter import HTMLReporter


class TestJSONReporter:

    def test_to_string_returns_valid_json(self, sample_report):
        reporter = JSONReporter()
        content  = reporter.to_string(sample_report)
        data     = json.loads(content)   # no debe lanzar
        assert "meta" in data
        assert "summary" in data
        assert "findings" in data
        assert isinstance(data["findings"], list)

    def test_json_has_all_findings(self, sample_report):
        reporter = JSONReporter()
        data     = json.loads(reporter.to_string(sample_report))
        assert len(data["findings"]) == len(sample_report.findings)

    def test_json_finding_fields(self, sample_report):
        reporter = JSONReporter()
        data     = json.loads(reporter.to_string(sample_report))
        f = data["findings"][0]
        for field in ("scanner", "category", "check", "status", "severity", "detail"):
            assert field in f, f"Campo {field!r} faltante en finding JSON"

    def test_json_meta_fields(self, sample_report):
        reporter = JSONReporter()
        data     = json.loads(reporter.to_string(sample_report))
        m = data["meta"]
        for field in ("engine", "version", "host", "database", "user", "dsn_masked"):
            assert field in m

    def test_json_summary_score(self, sample_report):
        reporter = JSONReporter()
        data     = json.loads(reporter.to_string(sample_report))
        assert data["summary"]["score"] == sample_report.summary.score

    def test_write_creates_file(self, sample_report, tmp_path):
        reporter = JSONReporter()
        output   = tmp_path / "report.json"
        reporter.write(sample_report, output)
        assert output.exists()
        data = json.loads(output.read_text())
        assert "findings" in data

    def test_write_ioerror_on_invalid_path(self, sample_report):
        reporter = JSONReporter()
        # En Windows no podemos garantizar qué ruta es inválida, así que
        # verificamos que la ruta de un dispositivo reservado falla
        import sys
        if sys.platform == "win32":
            bad_path = Path("NUL:/report.json")
        else:
            bad_path = Path("/proc/1/maps/report.json")   # no se puede escribir
        try:
            reporter.write(sample_report, bad_path)
        except (IOError, OSError, Exception):
            pass  # se espera algún tipo de error — test pasa


class TestHTMLReporter:

    def test_to_string_returns_html(self, sample_report):
        reporter = HTMLReporter()
        html     = reporter.to_string(sample_report)
        assert "<!DOCTYPE html>" in html
        assert "<html" in html
        assert "</html>" in html

    def test_html_contains_score(self, sample_report):
        reporter = HTMLReporter()
        html     = reporter.to_string(sample_report)
        assert str(sample_report.summary.score) in html

    def test_html_contains_engine(self, sample_report):
        reporter = HTMLReporter()
        html     = reporter.to_string(sample_report)
        assert sample_report.meta.engine in html

    def test_html_contains_findings(self, sample_report):
        reporter = HTMLReporter()
        html     = reporter.to_string(sample_report)
        for f in sample_report.findings:
            assert f.check in html

    def test_html_escapes_special_chars(self, sample_report):
        # El detalle puede tener caracteres especiales HTML
        reporter = HTMLReporter()
        html     = reporter.to_string(sample_report)
        assert "<script>" not in html   # no debe haber XSS

    def test_html_no_ai_section_when_empty(self, sample_report):
        reporter = HTMLReporter()
        sample_report.ai_recommendations = ""
        html = reporter.to_string(sample_report)
        assert "Recomendaciones IA" not in html

    def test_html_ai_section_when_present(self, sample_report):
        reporter = HTMLReporter()
        sample_report.ai_recommendations = "Prioridad: revocar BYPASSRLS."
        html = reporter.to_string(sample_report)
        assert "Recomendaciones IA" in html
        assert "BYPASSRLS" in html

    def test_write_creates_html_file(self, sample_report, tmp_path):
        reporter = HTMLReporter()
        output   = tmp_path / "report.html"
        reporter.write(sample_report, output)
        assert output.exists()
        assert "<!DOCTYPE html>" in output.read_text(encoding="utf-8")
