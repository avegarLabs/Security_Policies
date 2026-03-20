# tests/test_models/test_report.py

from datetime import datetime, timezone

import pytest

from dbsec.models.enums import Category, Severity, Status
from dbsec.models.finding import Finding
from dbsec.models.report import AuditMeta, AuditReport, AuditSummary


# ── Helpers ──────────────────────────────────────────────────────────────────

def make_meta(**overrides) -> AuditMeta:
    defaults = dict(
        engine           = "PostgreSQL",
        version          = "15.3",
        host             = "localhost:5432",
        database         = "appdb",
        user             = "auditor",
        dsn_masked       = "postgresql://auditor:***@localhost:5432/appdb",
        scan_duration_ms = 1200,
    )
    defaults.update(overrides)
    return AuditMeta(**defaults)


def make_finding(status: Status, severity: Severity, scanner: str = "ssl") -> Finding:
    return Finding(
        scanner        = scanner,
        category       = Category.SSL,
        check          = "Check de prueba",
        status         = status,
        severity       = severity,
        detail         = "Detalle técnico de prueba",
        recommendation = "Recomendación" if status in (Status.FAIL, Status.WARN) else "",
        raw_evidence   = {"key": "value"} if status in (Status.FAIL, Status.WARN) else {},
    )


# ── AuditMeta ────────────────────────────────────────────────────────────────

class TestAuditMeta:
    def test_creates_with_required_fields(self):
        meta = make_meta()
        assert meta.engine   == "PostgreSQL"
        assert meta.version  == "15.3"
        assert meta.host     == "localhost:5432"
        assert meta.database == "appdb"

    def test_timestamp_defaults_to_utc_now(self):
        meta = make_meta()
        assert meta.timestamp.tzinfo is not None
        assert meta.timestamp.tzinfo == timezone.utc

    def test_scan_duration_defaults_to_zero(self):
        meta = make_meta(scan_duration_ms=0)
        assert meta.scan_duration_ms == 0

    def test_scan_duration_cannot_be_negative(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            make_meta(scan_duration_ms=-1)

    def test_dsn_masked_does_not_require_password(self):
        meta = make_meta(dsn_masked="postgresql://auditor:***@host/db")
        assert "***" in meta.dsn_masked


# ── AuditSummary ─────────────────────────────────────────────────────────────

class TestAuditSummary:
    def test_default_summary_is_perfect_score(self):
        s = AuditSummary()
        assert s.score    == 100
        assert s.critical == 0
        assert s.high     == 0

    def test_from_findings_empty_list(self):
        s = AuditSummary.from_findings([])
        assert s.score      == 100
        assert s.pass_count == 0
        assert s.skip_count == 0

    def test_from_findings_counts_pass_and_skip(self):
        findings = [
            make_finding(Status.PASS, Severity.INFO),
            make_finding(Status.PASS, Severity.INFO),
            make_finding(Status.SKIP, Severity.INFO),
        ]
        s = AuditSummary.from_findings(findings)
        assert s.pass_count == 2
        assert s.skip_count == 1
        assert s.score      == 100  # PASS/SKIP no penalizan

    def test_from_findings_penalizes_fail(self):
        findings = [make_finding(Status.FAIL, Severity.HIGH)]
        s = AuditSummary.from_findings(findings)
        assert s.high  == 1
        assert s.score == 85  # 100 - 15

    def test_from_findings_penalizes_warn(self):
        findings = [make_finding(Status.WARN, Severity.MEDIUM)]
        s = AuditSummary.from_findings(findings)
        assert s.medium == 1
        assert s.score  == 92  # 100 - 8

    def test_from_findings_score_never_below_zero(self):
        findings = [make_finding(Status.FAIL, Severity.CRITICAL)] * 10
        s = AuditSummary.from_findings(findings)
        assert s.score    == 0
        assert s.critical == 10

    def test_from_findings_counts_all_severities(self):
        findings = [
            make_finding(Status.FAIL, Severity.CRITICAL),
            make_finding(Status.FAIL, Severity.HIGH),
            make_finding(Status.WARN, Severity.MEDIUM),
            make_finding(Status.WARN, Severity.LOW),
            make_finding(Status.FAIL, Severity.INFO),
        ]
        s = AuditSummary.from_findings(findings)
        assert s.critical == 1
        assert s.high     == 1
        assert s.medium   == 1
        assert s.low      == 1
        assert s.info     == 1
        # 25 + 15 + 8 + 3 + 0 = 51 → score = 49
        assert s.score    == 49

    def test_from_findings_mixed(self):
        findings = [
            make_finding(Status.PASS, Severity.INFO),
            make_finding(Status.SKIP, Severity.INFO),
            make_finding(Status.FAIL, Severity.CRITICAL),
        ]
        s = AuditSummary.from_findings(findings)
        assert s.pass_count == 1
        assert s.skip_count == 1
        assert s.critical   == 1
        assert s.score      == 75  # 100 - 25


# ── AuditReport ──────────────────────────────────────────────────────────────

class TestAuditReport:
    def test_creates_with_empty_findings(self):
        report = AuditReport(meta=make_meta(), findings=[])
        assert report.findings        == []
        assert report.ai_recommendations == ""

    def test_summary_auto_computed_from_findings(self):
        findings = [make_finding(Status.FAIL, Severity.HIGH)]
        report   = AuditReport(meta=make_meta(), findings=findings)
        assert report.summary.high  == 1
        assert report.summary.score == 85

    def test_summary_not_overwritten_if_provided(self):
        custom_summary = AuditSummary(score=42, high=3)
        report = AuditReport(
            meta=make_meta(),
            findings=[make_finding(Status.FAIL, Severity.CRITICAL)],
            summary=custom_summary,
        )
        assert report.summary.score == 42

    def test_compute_summary_recalculates(self):
        report = AuditReport(meta=make_meta(), findings=[])
        report.findings.append(make_finding(Status.FAIL, Severity.CRITICAL))
        report.compute_summary()
        assert report.summary.critical == 1
        assert report.summary.score    == 75

    def test_findings_by_scanner(self):
        findings = [
            make_finding(Status.FAIL, Severity.HIGH,   scanner="ssl"),
            make_finding(Status.PASS, Severity.INFO,   scanner="ssl"),
            make_finding(Status.FAIL, Severity.MEDIUM, scanner="privs"),
        ]
        report = AuditReport(meta=make_meta(), findings=findings)
        grouped = report.findings_by_scanner()
        assert len(grouped["ssl"])   == 2
        assert len(grouped["privs"]) == 1

    def test_findings_by_severity(self):
        findings = [
            make_finding(Status.FAIL, Severity.CRITICAL),
            make_finding(Status.FAIL, Severity.HIGH),
            make_finding(Status.FAIL, Severity.CRITICAL),
        ]
        report = AuditReport(meta=make_meta(), findings=findings)
        crits  = report.findings_by_severity(Severity.CRITICAL)
        assert len(crits) == 2

    def test_findings_by_status(self):
        findings = [
            make_finding(Status.PASS, Severity.INFO),
            make_finding(Status.FAIL, Severity.HIGH),
            make_finding(Status.SKIP, Severity.INFO),
        ]
        report = AuditReport(meta=make_meta(), findings=findings)
        assert len(report.findings_by_status(Status.PASS)) == 1
        assert len(report.findings_by_status(Status.FAIL)) == 1
        assert len(report.findings_by_status(Status.SKIP)) == 1

    def test_has_critical_true_when_critical_fail(self):
        findings = [make_finding(Status.FAIL, Severity.CRITICAL)]
        report   = AuditReport(meta=make_meta(), findings=findings)
        assert report.has_critical() is True

    def test_has_critical_false_when_no_critical(self):
        findings = [make_finding(Status.FAIL, Severity.HIGH)]
        report   = AuditReport(meta=make_meta(), findings=findings)
        assert report.has_critical() is False

    def test_has_critical_false_when_critical_pass(self):
        # Un CRITICAL que pasó no cuenta como "tiene critical"
        findings = [make_finding(Status.PASS, Severity.CRITICAL)]
        report   = AuditReport(meta=make_meta(), findings=findings)
        assert report.has_critical() is False

    def test_actionable_findings_excludes_pass_and_skip(self):
        findings = [
            make_finding(Status.PASS, Severity.INFO),
            make_finding(Status.SKIP, Severity.INFO),
            make_finding(Status.FAIL, Severity.HIGH),
            make_finding(Status.WARN, Severity.MEDIUM),
        ]
        report = AuditReport(meta=make_meta(), findings=findings)
        actionable = report.actionable_findings()
        assert len(actionable) == 2
        assert all(f.is_actionable for f in actionable)

    def test_str_representation(self):
        report = AuditReport(meta=make_meta(), findings=[])
        s = str(report)
        assert "PostgreSQL" in s
        assert "score="     in s
