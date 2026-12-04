"""Deterministic state transitions, cancellation, findings and export tests."""

import json
from pathlib import Path

from PySide6.QtWidgets import QMessageBox

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.diagnostic_jobs import JobState, JobResult
from network_diagnostic.gui.state import RunState
from network_diagnostic.gui.views.diagnostics import local_diagnostic_options


def local_options(window):
    budget = window.views["settings"].time_budget.value()
    return local_diagnostic_options(budget)


def start_local_run(window):
    return window.controller.start(**local_options(window))


def test_full_run_moves_through_collection_and_analysis_and_updates_views(qtbot, main_window, job_result):
    assert start_local_run(main_window) is True
    fake_job = main_window.controller.job
    assert main_window.state.run_state is RunState.RUNNING
    assert main_window.state.phase == "collection"
    assert main_window.views["home"].run_button.isEnabled() is False

    fake_job.finish(JobState.ANALYZING)
    main_window.controller.poll()
    assert main_window.state.phase == "analysis"

    fake_job.finish(JobState.COMPLETED, result=job_result)
    main_window.controller.poll()
    assert main_window.state.run_state is RunState.COMPLETED
    assert main_window.state.result is job_result

    home = main_window.views["home"]
    assert home.status_badge.text() == "Completed"
    assert home.status_values.values["Findings"].text() == str(len(job_result.report.findings))
    assert home.latest_values.values["Ruleset version"].text() == job_result.report.ruleset_version
    diagnostics = main_window.views["diagnostics"]
    assert diagnostics.model.rowCount() > 0
    assert diagnostics.result_summary.values["Snapshot"].text() == job_result.snapshot.snapshot_id
    analysis = main_window.views["analysis"]
    assert analysis.model.rowCount() == len(job_result.report.findings)


def test_overlapping_runs_are_rejected(qtbot, main_window):
    assert start_local_run(main_window) is True
    fake_job = main_window.controller.job
    before = len(fake_job.start_options)
    assert start_local_run(main_window) is False
    assert len(fake_job.start_options) == before
    assert main_window.state.run_state is RunState.RUNNING

    fake_job.finish(JobState.CANCELLED)
    main_window.controller.poll()
    assert main_window.state.run_state is RunState.CANCELLED


def test_cancellation_is_cooperative_and_discards_result(qtbot, main_window, job_result):
    assert start_local_run(main_window) is True
    fake_job = main_window.controller.job
    main_window.views["home"].cancel_button.click()
    assert fake_job.cancel_called is True
    assert main_window.state.phase == "cancelling"
    assert main_window.views["diagnostics"].cancel_button.isEnabled() is True

    fake_job.finish(JobState.CANCELLED)
    main_window.controller.poll()
    assert main_window.state.run_state is RunState.CANCELLED
    assert main_window.state.result is None
    assert fake_job.result is None


def test_backend_validation_failure_is_controlled(qtbot, main_window):
    fake_job = main_window.controller.job
    fake_job.failure = ValidationError("invalid request")
    assert main_window.controller.start(**local_options(main_window)) is False
    assert main_window.state.run_state is RunState.FAILED
    assert main_window.state.error_code == "invalid_request"
    assert len(fake_job.start_options) == 0


def test_timeout_and_failure_states(qtbot, main_window, job_result):
    fake_job = main_window.controller.job
    assert start_local_run(main_window) is True
    fake_job.finish(JobState.TIMED_OUT, result=job_result)
    main_window.controller.poll()
    assert main_window.state.run_state is RunState.TIMEOUT
    assert main_window.state.result is job_result

    fake_job.result = None
    fake_job.result_taken = False
    assert start_local_run(main_window) is True
    fake_job.finish(JobState.FAILED, error_code="diagnostic_failed")
    main_window.controller.poll()
    assert main_window.state.run_state is RunState.FAILED
    assert main_window.state.error_code == "diagnostic_failed"
    assert main_window.state.result is None


def test_partial_collection_is_not_presented_as_complete(qtbot, main_window, partial_job_result):
    fake_job = main_window.controller.job
    assert start_local_run(main_window) is True
    fake_job.finish(JobState.COMPLETED, result=partial_job_result)
    main_window.controller.poll()
    assert main_window.state.run_state is RunState.PARTIAL
    home = main_window.views["home"]
    assert home.status_badge.text() == "Partial"
    diagnostics = main_window.views["diagnostics"]
    assert diagnostics.model.rowCount() > 0


def test_empty_report_is_not_a_health_claim(qtbot, main_window, snapshot):
    from network_diagnostic.diagnostic_analysis.models import AnalysisReport

    report = AnalysisReport(snapshot_id=snapshot.snapshot_id, ruleset_version="0.9.0")
    result = JobResult(snapshot, report)
    main_window.state.generation = 1
    assert main_window.state.publish(1, RunState.COMPLETED, result=result) is True
    analysis = main_window.views["analysis"]
    assert analysis.model.rowCount() == 0
    assert "does not guarantee a healthy network" in analysis.empty_note.text()
    home = main_window.views["home"]
    for metric in home.severity_metrics.values():
        assert metric.value.text() == "0"


def test_finding_filter_search_and_detail_use_exact_key(qtbot, main_window, job_result):
    main_window.state.generation = 1
    main_window.state.publish(1, RunState.COMPLETED, result=job_result)
    analysis = main_window.views["analysis"]
    assert analysis.model.rowCount() > 0
    first_finding = job_result.report.findings[0]

    analysis.search.setText(first_finding.rule_id)
    assert analysis.proxy.rowCount() >= 1
    analysis.severity.setCurrentIndex(0)
    assert analysis.proxy.rowCount() >= 1

    analysis.table.selectRow(0)
    qtbot.wait(10)
    assert analysis._selected_key is not None
    selected = analysis._selected_finding()
    assert selected is not None
    assert selected.key == first_finding.key or selected.rule_id == first_finding.rule_id
    assert "FindingKey.rule_id:" in analysis.detail.toPlainText()
    assert "FindingKey.target:" in analysis.detail.toPlainText()

    analysis.search.setText("definitely-not-a-known-rule-target")
    assert analysis.proxy.rowCount() == 0
    analysis._selected_key = None
    analysis._refresh_detail()
    assert "Select a finding" in analysis.detail.toPlainText()


def test_untrusted_unicode_and_control_characters_stay_plain(qtbot, qapp):
    from PySide6.QtCore import Qt

    from network_diagnostic.gui.widgets import SafeLabel, SafeTextBrowser

    malicious = "<b>bold</b>\u202esudo\u200b\n\u2028\U000e0001"
    label = SafeLabel(malicious)
    assert label.textFormat() is Qt.PlainText
    assert "<b>bold</b>" in label.text()
    assert "\\u202E" in label.text()
    assert "\\u200B" in label.text()
    assert "\\u2028" in label.text()

    browser = SafeTextBrowser()
    browser.set_safe_text(malicious)
    assert "\\u202E" in browser.toPlainText()
    assert "\\u200B" in browser.toPlainText()
    assert "\\u2028" in browser.toPlainText()
    assert browser.openLinks() is False
    assert browser.openExternalLinks() is False
    del label
    del browser


def contains_key(value, key):
    if type(value) is dict:
        if key in value:
            return True
        for item in value.values():
            if contains_key(item, key):
                return True
    if type(value) in (list, tuple):
        for item in value:
            if contains_key(item, key):
                return True
    return False


def test_export_requires_warning_user_action_and_writes_backend_json(
    qtbot, main_window, job_result, tmp_path, monkeypatch,
):
    from network_diagnostic.gui import main_window as main_window_module

    export_path = Path(tmp_path) / "netrivux-report.json"

    class FakeWarningDialog:
        Yes = QMessageBox.Yes
        Cancel = QMessageBox.Cancel
        Warning = QMessageBox.Warning
        texts = []

        def __init__(self, parent=None) -> None:
            self.result = QMessageBox.Yes

        def exec_(self):
            return self.result

        def button(self, standard_button):
            return self

        def setIcon(self, icon):
            pass

        def setWindowTitle(self, title):
            pass

        def setTextFormat(self, text_format):
            pass

        def setStandardButtons(self, buttons):
            pass

        def setDefaultButton(self, button):
            pass

        def setText(self, text):
            FakeWarningDialog.texts.append(text)

    def fake_save(parent, title, directory, filter):
        return str(export_path), "JSON files (*.json)"

    main_window.state.generation = 1
    main_window.state.publish(1, RunState.COMPLETED, result=job_result)
    monkeypatch.setattr(main_window_module, "QMessageBox", FakeWarningDialog)
    monkeypatch.setattr(main_window_module.QFileDialog, "getSaveFileName", fake_save)

    with qtbot.waitSignal(main_window.controller.export_finished, timeout=5000) as blocker:
        main_window.export_current_report()

    assert FakeWarningDialog.texts, "the privacy warning must be shown before export"
    assert "not anonymized" in FakeWarningDialog.texts[0]
    assert blocker.args[0] is True
    assert export_path.is_file()

    payload = json.loads(export_path.read_text(encoding="utf-8"))
    assert payload["format"] == "netrivux-diagnostic-report"
    assert payload["snapshot"]["snapshot_id"] == job_result.snapshot.snapshot_id
    assert payload["analysis_report"]["snapshot_id"] == job_result.report.snapshot_id
    assert payload["analysis_report"]["ruleset_version"] == job_result.report.ruleset_version
    assert not contains_key(payload, "raw_output")
    assert main_window.statusBar().currentMessage().startswith("JSON report exported successfully")


def test_cancelled_warning_writes_nothing(qtbot, main_window, job_result, tmp_path, monkeypatch):
    from network_diagnostic.gui import main_window as main_window_module

    class FakeWarningDialog:
        Yes = QMessageBox.Yes
        Cancel = QMessageBox.Cancel
        Warning = QMessageBox.Warning

        def __init__(self, parent=None) -> None:
            self.result = QMessageBox.Cancel

        def exec_(self):
            return self.result

        def button(self, standard_button):
            return self

        def setIcon(self, icon):
            pass

        def setWindowTitle(self, title):
            pass

        def setTextFormat(self, text_format):
            pass

        def setStandardButtons(self, buttons):
            pass

        def setDefaultButton(self, button):
            pass

        def setText(self, text):
            pass

    export_path = Path(tmp_path) / "netrivux-report.json"

    def fake_save(parent, title, directory, filter):
        return str(export_path), "JSON files (*.json)"

    monkeypatch.setattr(main_window_module, "QMessageBox", FakeWarningDialog)
    monkeypatch.setattr(main_window_module.QFileDialog, "getSaveFileName", fake_save)
    main_window.state.generation = 1
    main_window.state.publish(1, RunState.COMPLETED, result=job_result)
    main_window.export_current_report()
    assert export_path.exists() is False
    assert main_window.controller.exporting is False


def test_safe_close_waits_for_cancellation_without_termination(qtbot, main_window, monkeypatch):
    from network_diagnostic.gui import main_window as main_window_module
    from PySide6.QtGui import QCloseEvent
    from PySide6.QtWidgets import QApplication

    assert start_local_run(main_window) is True
    fake_job = main_window.controller.job

    def accept_close(*arguments):
        return QMessageBox.Yes

    monkeypatch.setattr(main_window_module.QMessageBox, "question", staticmethod(accept_close))
    event = QCloseEvent()
    main_window.closeEvent(event)
    QApplication.processEvents()
    assert not event.isAccepted()
    assert main_window._closing is True
    assert fake_job.close_called is True
    assert fake_job.status.state is JobState.CANCELLING
    assert main_window.backend_badge.text() == "Backend: Closing safely"

    fake_job.finish(JobState.CANCELLED)
    main_window.controller.poll()
    assert main_window.state.run_state is RunState.CANCELLED
    main_window.controller._check_closed()
    assert main_window._close_allowed is True
