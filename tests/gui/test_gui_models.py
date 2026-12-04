"""Deterministic tests for GUI presentation helpers and Qt item models."""

from types import SimpleNamespace

import pytest
from PySide6.QtCore import QModelIndex, Qt

from network_diagnostic.diagnostic_analysis.models import FindingKey, Severity
from network_diagnostic.gui.findings_model import FindingFilterProxyModel, FindingTableModel
from network_diagnostic.gui.presentation import (
    NOT_RUN, collection_results, collection_summary, duration_text, enum_text,
    evaluation_for_finding, fallback, has_partial_collection, issue_codes,
    safe_join, safe_text, timestamp_text,
)
from network_diagnostic.gui.table_model import RowsTableModel
from network_diagnostic.snapshot.status import CollectionStatus


def test_presentation_helpers_cover_empty_boolean_and_duration_values(snapshot):
    assert safe_text(None) == "—"
    assert safe_text(True) == "Yes"
    assert safe_text(False) == "No"
    assert safe_text("<b>safe</b>") == "<b>safe</b>"
    assert safe_join(None) == "—"
    assert safe_join(()) == "None observed"
    assert safe_join(("a", "b"), " | ") == "a | b"
    assert enum_text(None) == "—"
    assert enum_text(CollectionStatus.NOT_COLLECTED) == "Not Collected"
    assert timestamp_text(None) == NOT_RUN
    assert timestamp_text(snapshot.started_at).startswith("2026-01-01")
    assert duration_text(None) == "—"
    assert duration_text(1.25) == "1.25 s"
    assert duration_text(61.25) == "1 min 1.2 s"
    assert fallback(None) == "—"
    assert fallback(None, "fallback") == "fallback"
    assert fallback(0) == 0
    assert issue_codes(snapshot.routing) == []
    assert has_partial_collection(None) is False
    assert collection_summary(None) == NOT_RUN


def test_collection_helpers_cover_missing_partial_and_unrequested_sections(snapshot, result_factory):
    snapshot.local_addresses = None
    snapshot.dns_configuration = None
    snapshot.interface_statistics = None
    snapshot.dns_query = result_factory(
        "dns.query", CollectionStatus.NOT_COLLECTED, issues=("not_requested",),
    )
    snapshot.dns_latency = result_factory(
        "dns.latency", CollectionStatus.FAILED, issues=("measurement_failed",),
    )
    results = tuple(collection_results(snapshot))
    assert snapshot.local_addresses not in results
    assert snapshot.dns_query in results
    assert has_partial_collection(snapshot) is True
    summary = collection_summary(snapshot)
    assert "partial" in summary
    assert "unavailable/failed" in summary
    assert tuple(collection_results(None)) == ()


def test_evaluation_lookup_returns_none_for_unknown_identity(job_result):
    finding = job_result.report.findings[0]
    unknown = SimpleNamespace(rule_id="UNKNOWN", target=finding.target)
    assert evaluation_for_finding(job_result.report, unknown) is None


def test_rows_table_model_validates_indices_roles_and_plain_text(qapp):
    model = RowsTableModel(("First", "Second"))
    model.set_rows((("<b>value</b>", "\u202econtrol"),))
    parent = model.index(0, 0)
    assert model.rowCount(parent) == 0
    assert model.columnCount(parent) == 0
    assert model.rowCount() == 1
    assert model.columnCount() == 2
    assert model.headerData(0, Qt.Horizontal) == "First"
    assert model.headerData(0, Qt.Vertical) is None
    assert model.headerData(0, Qt.Horizontal, Qt.UserRole) is None
    assert model.headerData(4, Qt.Horizontal) is None
    assert model.data(parent) == "<b>value</b>"
    assert model.data(parent, Qt.ToolTipRole) == "<b>value</b>"
    assert model.data(parent, Qt.UserRole) is None
    assert model.data(model.index(0, 1)) == "\\u202Econtrol"
    assert model.data(QModelIndex()) is None
    assert model.data(model.createIndex(4, 0)) is None
    assert model.data(model.createIndex(0, 9)) is None


def test_finding_table_model_exposes_structured_identity_and_roles(qapp, rich_job_result):
    model = FindingTableModel()
    reversed_report = SimpleNamespace(findings=tuple(reversed(rich_job_result.report.findings)))
    model.set_report(reversed_report)
    assert model._findings[0].severity is Severity.CRITICAL
    parent = model.index(0, 0)
    finding = rich_job_result.report.findings[0]
    assert model.rowCount(parent) == 0
    assert model.columnCount(parent) == 0
    assert model.headerData(0, Qt.Horizontal) == "Severity"
    assert model.headerData(0, Qt.Vertical) is None
    assert model.data(parent, Qt.UserRole) is finding
    assert model.data(parent, Qt.UserRole + 1) == finding.key
    assert finding.title in model.data(parent, Qt.ToolTipRole)
    assert model.data(parent) == "Critical"
    assert model.data(model.index(0, 1)) == finding.title
    assert model.data(model.index(0, 2)) == finding.target
    assert model.data(model.index(0, 3)) == finding.rule_id
    assert model.data(model.createIndex(0, 8)) is None
    assert model.data(parent, Qt.DecorationRole) is None
    assert model.data(QModelIndex()) is None
    model.set_report(None)
    assert model.rowCount() == 0


def test_finding_proxy_filters_every_identity_field_and_severity(qapp, rich_job_result):
    model = FindingTableModel()
    model.set_report(rich_job_result.report)
    proxy = FindingFilterProxyModel()
    proxy.setSourceModel(model)
    proxy.set_severity(Severity.WARNING)
    assert proxy.filterAcceptsRow(0, QModelIndex()) is False
    proxy.set_severity(None)
    proxy.set_query("")
    assert proxy.filterAcceptsRow(0, QModelIndex()) is True

    for query in (
        "sec_001", "tcp:127.0.0.1:22", "critical socket", "deterministic gui-only", "security",
    ):
        proxy.set_query(query)
        assert proxy.filterAcceptsRow(0, QModelIndex()) is True, query

    proxy.set_query("not-present")
    assert proxy.filterAcceptsRow(0, QModelIndex()) is False
    proxy.set_query("NET_099")
    assert proxy.filterAcceptsRow(1, QModelIndex()) is True
    proxy.set_query("packets")
    assert proxy.filterAcceptsRow(1, QModelIndex()) is False


def test_finding_proxy_sorts_by_severity_and_casefolded_text(qapp, rich_job_result):
    model = FindingTableModel()
    model.set_report(rich_job_result.report)
    proxy = FindingFilterProxyModel()
    proxy.setSourceModel(model)
    critical = model.index(0, 0)
    informational = model.index(1, 0)
    assert proxy.lessThan(informational, critical) is True
    assert proxy.lessThan(critical, informational) is False
    left = model.index(0, 3)
    right = model.index(1, 3)
    assert proxy.lessThan(right, left) is True
    assert proxy.lessThan(left, right) is False


def test_state_clear_result_and_resource_failures(qtbot, app_state, job_result, monkeypatch):
    from network_diagnostic.gui import resources
    from network_diagnostic.gui.state import RunState

    app_state.generation = 1
    app_state.publish(1, RunState.COMPLETED, result=job_result)
    app_state.clear_result()
    assert app_state.result is None
    assert app_state.snapshot is None
    assert app_state.report is None

    with pytest.raises(FileNotFoundError):
        resources.resource_path("missing-file.qss")
    with pytest.raises(FileNotFoundError):
        resources.resource_path("/etc/passwd")

    class FakeFile:
        def __init__(self, filename) -> None:
            self.filename = filename

        def open(self, mode):
            return False

    monkeypatch.setattr(resources, "QFile", FakeFile)
    with pytest.raises(RuntimeError):
        resources.load_theme()
