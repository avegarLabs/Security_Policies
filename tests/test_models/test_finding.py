# tests/test_models/test_finding.py

import pytest
from pydantic import ValidationError

from dbsec.models.enums import Category, Severity, Status
from dbsec.models.finding import Finding


# ── Helpers ──────────────────────────────────────────────────────────────────

def make_finding(**overrides) -> Finding:
    defaults = dict(
        scanner        = "ssl",
        category       = Category.SSL,
        check          = "SSL requerido en conexiones",
        status         = Status.FAIL,
        severity       = Severity.HIGH,
        detail         = "ssl=off encontrado en pg_settings",
        recommendation = "Establecer ssl=on en postgresql.conf",
        raw_evidence   = {"ssl": "off"},
    )
    defaults.update(overrides)
    return Finding(**defaults)


# ── Construcción válida ──────────────────────────────────────────────────────

class TestFindingConstruction:
    def test_creates_valid_finding(self):
        f = make_finding()
        assert f.scanner  == "ssl"
        assert f.status   == Status.FAIL
        assert f.severity == Severity.HIGH

    def test_recommendation_defaults_to_empty_string(self):
        f = make_finding(status=Status.PASS, recommendation="")
        assert f.recommendation == ""

    def test_raw_evidence_defaults_to_empty_dict(self):
        f = make_finding(raw_evidence={})
        assert f.raw_evidence == {}

    def test_scanner_is_lowercased(self):
        f = make_finding(scanner="SSL")
        assert f.scanner == "ssl"

    def test_scanner_is_stripped(self):
        f = make_finding(scanner="  ssl  ")
        assert f.scanner == "ssl"

    def test_check_is_stripped(self):
        f = make_finding(check="  SSL requerido  ")
        assert f.check == "SSL requerido"


# ── Validaciones ─────────────────────────────────────────────────────────────

class TestFindingValidation:
    def test_raises_if_scanner_empty(self):
        with pytest.raises(ValidationError, match="scanner"):
            make_finding(scanner="")

    def test_raises_if_scanner_whitespace(self):
        with pytest.raises(ValidationError, match="scanner"):
            make_finding(scanner="   ")

    def test_raises_if_check_empty(self):
        with pytest.raises(ValidationError, match="check"):
            make_finding(check="")

    def test_raises_if_check_exceeds_60_chars(self):
        with pytest.raises(ValidationError):
            make_finding(check="x" * 61)

    def test_check_of_exactly_60_chars_is_valid(self):
        f = make_finding(check="x" * 60)
        assert len(f.check) == 60

    def test_raises_if_detail_empty(self):
        with pytest.raises(ValidationError, match="detail"):
            make_finding(detail="")

    def test_raises_if_detail_whitespace(self):
        with pytest.raises(ValidationError, match="detail"):
            make_finding(detail="   ")


# ── Propiedades helpers ──────────────────────────────────────────────────────

class TestFindingProperties:
    def test_is_actionable_true_for_fail(self):
        assert make_finding(status=Status.FAIL).is_actionable is True

    def test_is_actionable_true_for_warn(self):
        assert make_finding(status=Status.WARN).is_actionable is True

    def test_is_actionable_false_for_pass(self):
        assert make_finding(status=Status.PASS).is_actionable is False

    def test_is_actionable_false_for_skip(self):
        assert make_finding(status=Status.SKIP).is_actionable is False

    def test_passed_true_for_pass(self):
        assert make_finding(status=Status.PASS).passed is True

    def test_passed_false_for_fail(self):
        assert make_finding(status=Status.FAIL).passed is False

    def test_skipped_true_for_skip(self):
        assert make_finding(status=Status.SKIP).skipped is True

    def test_skipped_false_for_fail(self):
        assert make_finding(status=Status.FAIL).skipped is False

    def test_severity_css_class(self):
        assert make_finding(severity=Severity.CRITICAL).severity_css_class() == "severity-critical"
        assert make_finding(severity=Severity.HIGH).severity_css_class()     == "severity-high"
        assert make_finding(severity=Severity.INFO).severity_css_class()     == "severity-info"

    def test_str_representation(self):
        f = make_finding()
        s = str(f)
        assert "FAIL" in s
        assert "ssl"  in s


# ── Serialización Pydantic ───────────────────────────────────────────────────

class TestFindingSerialization:
    def test_model_dump_contains_all_fields(self):
        f = make_finding()
        d = f.model_dump()
        assert "scanner"        in d
        assert "category"       in d
        assert "check"          in d
        assert "status"         in d
        assert "severity"       in d
        assert "detail"         in d
        assert "recommendation" in d
        assert "raw_evidence"   in d

    def test_model_dump_enums_as_values(self):
        f = make_finding()
        d = f.model_dump()
        assert d["status"]   == "FAIL"
        assert d["severity"] == "HIGH"
        assert d["category"] == "ssl"

    def test_round_trip_from_dict(self):
        f = make_finding()
        d = f.model_dump()
        f2 = Finding(**d)
        assert f2 == f
