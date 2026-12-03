"""GUI entry-point, optional dependency, bootstrap and export failure tests."""

import json
import runpy
import sys
from types import ModuleType
from unittest.mock import Mock, patch

import pytest

from network_diagnostic.gui.export import ExportWorker
from network_diagnostic.gui.launcher import _missing_pyside

GUI = "network_diagnostic.gui"


def test_launcher_missing_dependency_cause_detection_and_success(monkeypatch):
    direct = ModuleNotFoundError("No module named PySide6", name="PySide6")
    assert _missing_pyside(direct) is True
    cause = ModuleNotFoundError("No module named PySide6.QtCore", name="PySide6.QtCore")
    outer = ModuleNotFoundError("GUI import failed", name="network_diagnostic.gui.app")
    outer.__cause__ = cause
    assert _missing_pyside(outer) is True
    unrelated = ModuleNotFoundError("other", name="other")
    unrelated.__cause__ = ModuleNotFoundError("other", name="other")
    assert _missing_pyside(unrelated) is False
    unrelated.__cause__ = RuntimeError("other")
    assert _missing_pyside(unrelated) is False

    application = ModuleType(f"{GUI}.app")
    application.main = Mock(return_value=17)
    with patch.dict(sys.modules):
        sys.modules[f"{GUI}.app"] = application
        from network_diagnostic.gui import launcher

        assert launcher.run() == 17
    application.main.assert_called_once_with()


def test_launcher_reraises_unrelated_import_error():
    with patch.dict(sys.modules):
        sys.modules[f"{GUI}.app"] = None
        from network_diagnostic.gui import launcher

        with pytest.raises(ModuleNotFoundError) as caught:
            launcher.run()
    assert caught.value.name == f"{GUI}.app"


def test_module_entry_point_uses_launcher_without_starting_qt(monkeypatch):
    from network_diagnostic.gui import launcher

    monkeypatch.setattr(launcher, "run", Mock(return_value=0))
    with pytest.raises(SystemExit) as caught:
        runpy.run_module(GUI, run_name="__main__")
    assert caught.value.code == 0
    launcher.run.assert_called_once_with()


def test_create_application_with_new_and_existing_instances(qtbot, monkeypatch):
    from network_diagnostic.gui import app as app_module

    application = Mock()
    application_class = Mock()
    application_class.instance.return_value = None
    application_class.return_value = application
    font = Mock()
    font.pointSize.return_value = 12
    monkeypatch.setattr(app_module, "QApplication", application_class)
    monkeypatch.setattr(app_module.QFontDatabase, "systemFont", Mock(return_value=font))
    monkeypatch.setattr(app_module, "icon", Mock())
    monkeypatch.setattr(app_module, "palette", Mock())
    monkeypatch.setattr(app_module, "load_theme", Mock(return_value="theme"))

    assert app_module.create_application() is application
    application_class.assert_called_once_with(sys.argv)
    application.setApplicationName.assert_called_once_with("Netrivux")
    application.setStyleSheet.assert_called_once_with("theme")
    font.setPointSize.assert_not_called()
    application.exec_.assert_not_called()


def test_create_application_small_font_and_main_return_value(qtbot, monkeypatch):
    from network_diagnostic.gui import app as app_module

    application = Mock()
    font = Mock()
    font.pointSize.return_value = 8
    monkeypatch.setattr(app_module.QApplication, "instance", Mock(return_value=application))
    monkeypatch.setattr(app_module.QFontDatabase, "systemFont", Mock(return_value=font))
    monkeypatch.setattr(app_module, "icon", Mock())
    monkeypatch.setattr(app_module, "palette", Mock())
    monkeypatch.setattr(app_module, "load_theme", Mock(return_value="theme"))
    assert app_module.create_application(["netrivux-test"]) is application
    font.setPointSize.assert_called_once_with(10)

    application.exec_.return_value = 23
    window = Mock()
    monkeypatch.setattr(app_module, "create_application", Mock(return_value=application))
    monkeypatch.setattr(app_module, "MainWindow", Mock(return_value=window))
    assert app_module.main(["netrivux-test"]) == 23
    window.show.assert_called_once_with()
    application.exec_.assert_called_once_with()


def test_export_worker_success_is_atomic_backend_json(qtbot, job_result, tmp_path):
    destination = tmp_path / "direct-export.json"
    worker = ExportWorker(job_result, str(destination))
    succeeded = Mock()
    failed = Mock()
    worker.signals.succeeded.connect(succeeded)
    worker.signals.failed.connect(failed)
    worker.run()
    succeeded.assert_called_once_with()
    failed.assert_not_called()
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["snapshot"]["snapshot_id"] == job_result.snapshot.snapshot_id
    assert payload["analysis_report"]["schema_version"] == 1


class FakeSaveFile:
    behavior = "open"
    instances = []

    def __init__(self, filename) -> None:
        self.filename = filename
        self.cancelled = False
        self.written = None
        FakeSaveFile.instances.append(self)

    def open(self, mode):
        return self.behavior != "open"

    def write(self, data):
        self.written = data
        if self.behavior == "write":
            return len(data) - 1
        return len(data)

    def commit(self):
        return self.behavior != "commit"

    def cancelWriting(self):
        self.cancelled = True


@pytest.mark.parametrize("behavior, code", [
    ("open", "export_open_failed"),
    ("write", "export_write_failed"),
    ("commit", "export_commit_failed"),
])
def test_export_worker_reports_controlled_file_failures(
    qtbot, monkeypatch, job_result, behavior, code,
):
    from network_diagnostic.gui import export as export_module

    FakeSaveFile.behavior = behavior
    FakeSaveFile.instances = []
    monkeypatch.setattr(export_module, "QSaveFile", FakeSaveFile)
    worker = ExportWorker(job_result, "unused.json")
    failed = Mock()
    succeeded = Mock()
    worker.signals.failed.connect(failed)
    worker.signals.succeeded.connect(succeeded)
    worker.run()
    failed.assert_called_once_with(code)
    succeeded.assert_not_called()
    output = FakeSaveFile.instances[0]
    if behavior == "write":
        assert output.cancelled is True


def test_export_worker_cancels_after_serialization_error(qtbot, monkeypatch, job_result):
    from network_diagnostic.gui import export as export_module

    FakeSaveFile.behavior = "success"
    FakeSaveFile.instances = []
    monkeypatch.setattr(export_module, "QSaveFile", FakeSaveFile)
    monkeypatch.setattr(export_module, "snapshot_to_dict", Mock(side_effect=ValueError("invalid model")))
    worker = ExportWorker(job_result, "unused.json")
    failed = Mock()
    worker.signals.failed.connect(failed)
    worker.run()
    failed.assert_called_once_with("export_failed")
    assert FakeSaveFile.instances[0].cancelled is True
