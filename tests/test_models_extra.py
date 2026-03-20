# tests/test_models.py

import pytest
from datetime import datetime, timezone

from dbsec.models.enums import Severity, Status, Category, SEVERITY_SCORE_PENALTY
from dbsec.models.finding import Finding
from dbsec.models.report import AuditMeta, AuditSummary, AuditReport


# ── Finding ───────────────────────────────────────────────────────────────────

class TestFinding:

    def test_create_minimal_finding(self):
        f = Finding(
            scanner="ssl",
            category=Category.SSL,
            check="SSL habilitado",
            status=Status.PASS,
            severity=Severity.INFO,
            detail="ssl = on",
        )
        assert f.scanner  == "ssl"
        assert f.status   == Status.PASS
        assert f.severity == Severity.INFO

    def test_scanner_normalized_lowercase(self):
        f = Finding(
            scanner="SSL", category=Category.SSL,
            check="x", status=Status.PASS,
            severity=Severity.INFO, detail="d",
        )
        assert f.scanner == "ssl"

    def test_check_max_length_enforced(self):
        with pytest.raises(Exception):
            Finding(
                scanner="ssl", category=Category.SSL,
                check="x" * 61,  # > 60 chars
                status=Status.PASS, severity=Severity.INFO, detail="d",
            )

    def test_is_actionable_fail(self):
        f = Finding(
            scanner="ssl", category=Category.SSL, check="x",
            status=Status.FAIL, severity=Severity.HIGH, detail="d",
        )
        assert f.is_actionable is True

    def test_is_actionable_pass(self):
        f = Finding(
            scanner="ssl", category=Category.SSL, check="x",
            status=Status.PASS, severity=Severity.INFO, detail="d",
        )
        assert f.is_actionable is False

    def test_passed_property(self):
        f = Finding(
            scanner="ssl", category=Category.SSL, check="x",
            status=Status.PASS, severity=Severity.INFO, detail="d",
        )
        assert f.passed is True

    def test_skipped_property(self):
        f = Finding(
            scanner="ssl", category=Category.SSL, check="x",
            status=Status.SKIP, severity=Severity.INFO, detail="d",
        )
        assert f.skipped is True

    def test_severity_css_class(self):
        f = Finding(
            scanner="ssl", category=Category.SSL, check="x",
            status=Status.FAIL, severity=Severity.CRITICAL, detail="d",
        )
        assert f.severity_css_class() == "severity-critical"


# ── AuditSummary ──────────────────────────────────────────────────────────────

class TestAuditSummary:

    def _make_finding(self, status: Status, severity: Severity) -> Finding:
        return Finding(
            scanner="test", category=Category.CONFIG,
            check="x", status=status, severity=severity, detail="d",
        )

    def test_from_findings_pass_only(self):
        findings = [self._make_finding(Status.PASS, Severity.INFO) for _ in range(3)]
        s = AuditSummary.from_findings(findings)
        assert s.score == 100
        assert s.pass_count == 3
        assert s.critical == 0

    def test_from_findings_critical_penalty(self):
        findings = [self._make_finding(Status.FAIL, Severity.CRITICAL)]
        s = AuditSummary.from_findings(findings)
        assert s.score == 100 - SEVERITY_SCORE_PENALTY[Severity.CRITICAL]
        assert s.critical == 1

    def test_from_findings_score_min_zero(self):
        findings = [
            self._make_finding(Status.FAIL, Severity.CRITICAL) for _ in range(10)
        ]
        s = AuditSummary.from_findings(findings)
        assert s.score == 0   # no puede ser negativo

    def test_from_findings_skip_no_penalty(self):
        findings = [self._make_finding(Status.SKIP, Severity.HIGH)]
        s = AuditSummary.from_findings(findings)
        assert s.score == 100
        assert s.skip_count == 1

    def test_from_findings_mixed(self):
        findings = [
            self._make_finding(Status.FAIL, Severity.HIGH),
            self._make_finding(Status.WARN, Severity.MEDIUM),
            self._make_finding(Status.PASS, Severity.INFO),
            self._make_finding(Status.SKIP, Severity.INFO),
        ]
        s = AuditSummary.from_findings(findings)
        penalty = (SEVERITY_SCORE_PENALTY[Severity.HIGH]
                   + SEVERITY_SCORE_PENALTY[Severity.MEDIUM])
        assert s.score == 100 - penalty
        assert s.high == 1
        assert s.medium == 1
        assert s.pass_count == 1
        assert s.skip_count == 1


# ── AuditReport ───────────────────────────────────────────────────────────────

class TestAuditReport:

    def _meta(self) -> AuditMeta:
        return AuditMeta(
            engine="PostgreSQL", version="15.3",
            host="localhost:5432", database="db",
            user="user", dsn_masked="postgresql://user:***@localhost/db",
        )

    def _finding(self, status: Status, severity: Severity) -> Finding:
        return Finding(
            scanner="ssl", category=Category.SSL, check="x",
            status=status, severity=severity, detail="d",
        )

    def test_auto_compute_summary(self):
        findings = [self._finding(Status.FAIL, Severity.CRITICAL)]
        report   = AuditReport(meta=self._meta(), findings=findings)
        assert report.summary.critical == 1
        assert report.summary.score < 100

    def test_has_critical_true(self):
        findings = [self._finding(Status.FAIL, Severity.CRITICAL)]
        report   = AuditReport(meta=self._meta(), findings=findings)
        assert report.has_critical() is True

    def test_has_critical_false(self):
        findings = [self._finding(Status.PASS, Severity.INFO)]
        report   = AuditReport(meta=self._meta(), findings=findings)
        assert report.has_critical() is False

    def test_findings_by_scanner(self):
        findings = [
            self._finding(Status.PASS, Severity.INFO),
            Finding(
                scanner="privs", category=Category.AUTHZ, check="x",
                status=Status.FAIL, severity=Severity.HIGH, detail="d",
            ),
        ]
        report = AuditReport(meta=self._meta(), findings=findings)
        by_scanner = report.findings_by_scanner()
        assert "ssl" in by_scanner
        assert "privs" in by_scanner
        assert len(by_scanner["ssl"]) == 1

    def test_actionable_findings(self):
        findings = [
            self._finding(Status.PASS, Severity.INFO),
            self._finding(Status.FAIL, Severity.HIGH),
            self._finding(Status.WARN, Severity.MEDIUM),
            self._finding(Status.SKIP, Severity.INFO),
        ]
        report = AuditReport(meta=self._meta(), findings=findings)
        actionable = report.actionable_findings()
        assert len(actionable) == 2

    def test_compute_summary_refresh(self):
        report = AuditReport(meta=self._meta(), findings=[])
        report.findings.append(self._finding(Status.FAIL, Severity.CRITICAL))
        report.compute_summary()
        assert report.summary.critical == 1
