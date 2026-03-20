# tests/test_models/test_enums.py

import pytest

from dbsec.models.enums import (
    SEVERITY_COLORS,
    SEVERITY_SCORE_PENALTY,
    STATUS_ICONS,
    Category,
    Severity,
    Status,
)


# ── Severity ─────────────────────────────────────────────────────────────────

class TestSeverity:
    def test_all_values_defined(self):
        assert set(Severity) == {
            Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
            Severity.LOW, Severity.INFO,
        }

    def test_is_string_enum(self):
        assert Severity.CRITICAL == "CRITICAL"
        assert Severity.HIGH     == "HIGH"
        assert Severity.MEDIUM   == "MEDIUM"
        assert Severity.LOW      == "LOW"
        assert Severity.INFO     == "INFO"

    def test_can_be_used_as_dict_key(self):
        d = {Severity.CRITICAL: 1}
        assert d[Severity.CRITICAL] == 1


# ── Status ───────────────────────────────────────────────────────────────────

class TestStatus:
    def test_all_values_defined(self):
        assert set(Status) == {Status.PASS, Status.FAIL, Status.WARN, Status.SKIP}

    def test_is_string_enum(self):
        assert Status.PASS == "PASS"
        assert Status.FAIL == "FAIL"
        assert Status.WARN == "WARN"
        assert Status.SKIP == "SKIP"


# ── Category ─────────────────────────────────────────────────────────────────

class TestCategory:
    def test_all_values_defined(self):
        assert set(Category) == {
            Category.SSL, Category.AUTH, Category.AUTHZ,
            Category.AUDIT, Category.CONFIG, Category.NETWORK,
        }

    def test_values_are_lowercase(self):
        for cat in Category:
            assert cat.value == cat.value.lower()


# ── SEVERITY_SCORE_PENALTY ───────────────────────────────────────────────────

class TestSeverityScorePenalty:
    def test_all_severities_present(self):
        for sev in Severity:
            assert sev in SEVERITY_SCORE_PENALTY

    def test_penalty_values(self):
        assert SEVERITY_SCORE_PENALTY[Severity.CRITICAL] == 25
        assert SEVERITY_SCORE_PENALTY[Severity.HIGH]     == 15
        assert SEVERITY_SCORE_PENALTY[Severity.MEDIUM]   == 8
        assert SEVERITY_SCORE_PENALTY[Severity.LOW]      == 3
        assert SEVERITY_SCORE_PENALTY[Severity.INFO]     == 0

    def test_info_has_zero_penalty(self):
        assert SEVERITY_SCORE_PENALTY[Severity.INFO] == 0

    def test_penalties_are_non_negative(self):
        for sev, penalty in SEVERITY_SCORE_PENALTY.items():
            assert penalty >= 0, f"{sev} tiene penalización negativa"


# ── SEVERITY_COLORS ──────────────────────────────────────────────────────────

class TestSeverityColors:
    def test_all_severities_have_color(self):
        for sev in Severity:
            assert sev in SEVERITY_COLORS
            assert isinstance(SEVERITY_COLORS[sev], str)
            assert SEVERITY_COLORS[sev]  # no vacío


# ── STATUS_ICONS ─────────────────────────────────────────────────────────────

class TestStatusIcons:
    def test_all_statuses_have_icon(self):
        for status in Status:
            assert status in STATUS_ICONS

    def test_icon_is_tuple_of_two_strings(self):
        for status, icon in STATUS_ICONS.items():
            assert isinstance(icon, tuple)
            assert len(icon) == 2
            icon_char, color = icon
            assert isinstance(icon_char, str) and icon_char
            assert isinstance(color, str) and color
