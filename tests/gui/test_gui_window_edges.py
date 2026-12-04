"""Main-window settings, action, export-dialog and close boundary tests."""

from importlib.metadata import PackageNotFoundError
from unittest.mock import Mock

from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication, QMessageBox

from network_diagnostic.diagnostic_jobs import JobState
from network_diagnostic.gui.state import RunState


class FakeWarningDialog:
    Yes = QMessageBox.Yes
    Cancel = QMessageBox.Cancel
    Warning = QMessageBox.Warning

    def __init__(self, parent=None) -> None:
        pass

    def setIcon(self, icon):
        pass

    def setWindowTitle(self, title):
        pass

    def setTextFormat(self, text_format):
        pass

    def setText(self, text):
        pass

    def setStandardButtons(self, buttons):
        pass

    def button(self, standard_button):
        return self

    def setDefaultButton(self, button):
        pass

    def exec_(self):
        return QMessageBox.Yes


def test_default_window_repairs_invalid_budget(qtbot, fake_settings):
    from network_diagnostic.gui.main_window import MainWindow

    fake_settings.values["diagnostics/time_budget"] = 999
    fake_settings.values["ui/compact_sidebar"] = True
    fake_settings.values["ui/decorative_globe"] = False
    window = MainWindow()
    qtbot.addWidget(window)
    assert window.views["settings"].time_budget.value() == 30
    assert window.sidebar.collapsed is True
    assert window.views["home"].hero.globe.isHidden()
    assert window.controller.parent() is window
    window.controller.request_close()
    window.controller._timer.stop()


def test_navigation_rejects_unknown_or_closing_and_quick_buttons_work(qtbot, main_window):
    current = main_window.stack.currentWidget()
    main_window.navigate("not-a-view")
    assert main_window.stack.currentWidget() is current
    main_window.views["home"].analysis_button.click()
    assert main_window.stack.currentWidget() is main_window.views["analysis"]
    main_window.views["home"].report_button.click()
    assert main_window.stack.currentWidget() is main_window.views["reports"]
    main_window._closing = True
    main_window.navigate("home")
    assert main_window.stack.currentWidget() is main_window.views["reports"]
    main_window._closing = False


def test_home_run_action_and_failed_start_update_window(qtbot, main_window):
    from network_diagnostic.gui.views.diagnostics import comprehensive_options

    main_window.views["home"].run_button.click()
    expected = comprehensive_options(main_window.views["settings"].time_budget.value())
    assert main_window.controller.job.start_options == [expected]
    assert main_window.state.run_state is RunState.RUNNING
    main_window.controller.job.finish(JobState.CANCELLED)
    main_window.controller.poll()

    main_window.controller.job.failure = RuntimeError("closed")
    main_window._start_diagnostics({"time_budget": 1})
    assert main_window.statusBar().currentMessage() == "The diagnostic controller is busy or closed."


def test_export_without_result_and_empty_or_extensionless_file_choice(qtbot, main_window, job_result, monkeypatch):
    from network_diagnostic.gui import main_window as main_window_module

    main_window.export_current_report()
    assert "No completed in-memory result" in main_window.statusBar().currentMessage()
    main_window.state.generation = 1
    main_window.state.publish(1, RunState.COMPLETED, result=job_result)
    export = Mock()
    monkeypatch.setattr(main_window.controller, "export_result", export)
    monkeypatch.setattr(main_window_module, "QMessageBox", FakeWarningDialog)
    monkeypatch.setattr(
        main_window_module.QFileDialog, "getSaveFileName", Mock(return_value=("", "JSON files (*.json)")),
    )
    main_window.export_current_report()
    export.assert_not_called()

    monkeypatch.setattr(
        main_window_module.QFileDialog, "getSaveFileName", Mock(return_value=("chosen-report", "JSON files (*.json)")),
    )
    main_window.export_current_report()
    export.assert_called_once_with("chosen-report.json")


def test_export_failure_and_budget_setting_are_visible(qtbot, main_window):
    main_window._export_finished(False, "export_open_failed")
    assert "export_open_failed" in main_window.statusBar().currentMessage()
    main_window.views["settings"].time_budget.setValue(45)
    assert main_window.views["settings"].time_budget.value() == 45
    assert main_window.settings.values["diagnostics/time_budget"] == 45


def test_close_allowed_and_repeated_close_paths(qtbot, main_window):
    event = QCloseEvent()
    main_window._close_allowed = True
    main_window.closeEvent(event)
    assert event.isAccepted() is True

    main_window._close_allowed = False
    main_window._closing = True
    repeated = QCloseEvent()
    main_window.closeEvent(repeated)
    assert repeated.isAccepted() is False


def test_about_version_fallback(qtbot, monkeypatch):
    from network_diagnostic.gui.views import misc

    monkeypatch.setattr(misc, "version", Mock(side_effect=PackageNotFoundError("missing")))
    assert misc.software_version() == "Unknown (package metadata unavailable)"


def test_close_waits_for_export_and_export_disables_conflicting_actions(qtbot, main_window, job_result, monkeypatch):
    from network_diagnostic.gui import main_window as main_window_module

    main_window.state.generation = 1
    main_window.state.publish(1, RunState.COMPLETED, result=job_result)
    main_window.controller._exporting = True
    main_window.state.exporting = True
    main_window.state.run_changed.emit()
    assert not main_window.views["reports"].export_button.isEnabled()
    assert not main_window.views["home"].run_button.isEnabled()
    assert not main_window.views["tools"].run_button.isEnabled()

    def accept_close(*arguments):
        return QMessageBox.Yes

    monkeypatch.setattr(main_window_module.QMessageBox, "question", staticmethod(accept_close))
    event = QCloseEvent()
    main_window.closeEvent(event)
    QApplication.processEvents()
    assert main_window._closing is True
    assert main_window._close_allowed is False
    main_window.controller.job.finish(JobState.COMPLETED)
    main_window.controller._export_succeeded()
    assert main_window.state.exporting is False
    assert main_window._close_allowed is True


def test_controller_with_existing_parent_is_not_reparented(qtbot, app_state, fake_settings):
    from PySide6.QtWidgets import QWidget

    from network_diagnostic.gui.controller import DiagnosticController
    from network_diagnostic.gui.main_window import MainWindow
    from gui.conftest import FakeDiagnosticJob

    parent = QWidget()
    controller = DiagnosticController(app_state, FakeDiagnosticJob())
    controller.setParent(parent)
    window = MainWindow(app_state, controller)
    qtbot.addWidget(window)
    assert controller.parent() is parent
    controller.request_close()
    controller._timer.stop()
    parent.deleteLater()
    QApplication.processEvents()
