"""GUI architecture and security boundaries.

The tests keep the backend and CLI usable without PySide6 and keep the GUI layer
free of process execution, network access and active content.
"""

import ast
import importlib
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import network_diagnostic
import pytest

PACKAGE = "network_diagnostic"
PACKAGE_DIR = Path(network_diagnostic.__file__).parent
GUI = f"{PACKAGE}.gui"
ENGINE_PREFIXES = (
    f"{PACKAGE}.common", f"{PACKAGE}.diagnostics", f"{PACKAGE}.snapshot",
    f"{PACKAGE}.diagnostic_analysis", f"{PACKAGE}.infrastructure",
)


def source_text(relative_name):
    path = PACKAGE_DIR.joinpath(*relative_name.split(".")).with_suffix(".py")
    return path.read_text(encoding="utf-8")


ALLOWED_STANDARD = {"datetime", "enum", "json", "math", "pathlib", "sys"}


def imported_names(source):
    tree = ast.parse(source)
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            found.add(node.module)
    return found


def test_gui_modules_exist_without_side_effects():
    expected = {
        GUI, f"{GUI}.__main__", f"{GUI}.app", f"{GUI}.controller", f"{GUI}.export",
        f"{GUI}.findings_model", f"{GUI}.launcher", f"{GUI}.main_window", f"{GUI}.presentation",
        f"{GUI}.resources", f"{GUI}.state", f"{GUI}.table_model", f"{GUI}.widgets",
        f"{GUI}.views", f"{GUI}.views.analysis", f"{GUI}.views.diagnostics", f"{GUI}.views.home",
        f"{GUI}.views.misc", f"{GUI}.views.network", f"{GUI}.views.reports",
    }
    actual = set()
    for path in PACKAGE_DIR.glob("gui/**/*.py"):
        parts = list(path.relative_to(PACKAGE_DIR.parent).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        actual.add(".".join(parts))
    assert actual == expected


def test_backend_and_cli_import_without_pyside_and_gui(subprocess_run, system_command, monkeypatch, capsys):
    read_input = Mock(side_effect=AssertionError("Backend and CLI must not request input"))
    monkeypatch.setattr("builtins.input", read_input)
    with patch.dict(sys.modules):
        sys.modules["PySide6"] = None
        for name in (
            GUI, f"{GUI}.app", f"{GUI}.controller", f"{GUI}.main_window", f"{GUI}.views",
        ):
            sys.modules[name] = None

        service = importlib.import_module(f"{PACKAGE}.diagnostic_service")
        cli = importlib.import_module(f"{PACKAGE}.cli.main")

        assert callable(service.collect_diagnostic_snapshot)
        assert callable(cli.run)
        assert sys.modules["PySide6"] is None
        assert sys.modules[GUI] is None

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    read_input.assert_not_called()
    subprocess_run.assert_not_called()
    system_command.assert_not_called()


def test_gui_imports_only_backend_public_layers_and_qt():
    allowed = {GUI, f"{PACKAGE}.common.exceptions", f"{PACKAGE}.common.presentation",
               f"{PACKAGE}.diagnostic_analysis.models", f"{PACKAGE}.diagnostic_service", f"{PACKAGE}.diagnostic_jobs",
               f"{PACKAGE}.snapshot.status", f"{GUI}.controller", f"{GUI}.export", f"{GUI}.findings_model",
               f"{GUI}.presentation", f"{GUI}.resources", f"{GUI}.state", f"{GUI}.table_model", f"{GUI}.views",
               f"{GUI}.main_window", f"{GUI}.widgets", f"{GUI}.app", f"{GUI}.launcher"}
    for path in PACKAGE_DIR.glob("gui/**/*.py"):
        if path.name == "__init__.py":
            continue
        source = path.read_text(encoding="utf-8")
        for name in imported_names(source):
            if name.startswith(PACKAGE + "."):
                assert name in allowed or name.startswith(f"{GUI}.views."), f"{path} imports {name}"
            else:
                allowed_standard = name in ALLOWED_STANDARD or name == "importlib.metadata"
                assert allowed_standard or name == "PySide6" or name.startswith("PySide6."), f"{path} imports {name}"


def test_gui_layer_has_no_process_execution_or_dynamic_content():
    forbidden_names = {"subprocess", "os.system", "Popen", "system", "check_output", "exec", "eval"}
    for path in PACKAGE_DIR.glob("gui/**/*.py"):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in forbidden_names:
                raise AssertionError(f"{path}:{node.lineno} uses forbidden operation {node.id}")
            if isinstance(node, ast.Attribute) and node.attr in ("Popen", "terminate", "quit"):
                raise AssertionError(f"{path}:{node.lineno} uses forbidden Qt/process operation {node.attr}")


def test_gui_resources_are_local_and_static():
    root = PACKAGE_DIR / "gui" / "resources"
    files = []
    for path in root.rglob("*"):
        if path.is_file():
            files.append(path)
    assert len(files) >= 14
    allowed_suffixes = {".qss", ".svg"}
    for path in files:
        assert path.suffix in allowed_suffixes
        text = path.read_text(encoding="utf-8")
        for forbidden in ("<script", "<foreignObject", "@import", "href=", "src=", "https://"):
            assert forbidden not in text, f"{path} references external active content"
        if "url(" in text:
            assert "url(#" in text and text.count("url(") == text.count("url(#"), f"{path} references an external URL"
        if "http://" in text:
            assert 'xmlns="http://www.w3.org/2000/svg"' in text, f"{path} references an external URL"
        for forbidden in ("ping", "dig", "nmcli", "resolvectl", "sudo"):
            assert forbidden not in text, f"{path} names a system command"


def test_launcher_explains_missing_optional_dependency():
    # Block every cached Qt submodule as well as the top-level package. Otherwise
    # an earlier pytest-qt test can let app import successfully and enter exec().
    with patch.dict(sys.modules):
        for name in tuple(sys.modules):
            if name == "PySide6" or name.startswith("PySide6."):
                sys.modules[name] = None
        sys.modules.pop(f"{GUI}.app", None)
        launcher = importlib.import_module(f"{GUI}.launcher")
        with pytest.raises(SystemExit) as caught:
            launcher.run()
    assert "network-diagnostic[gui]" in str(caught.value)


def test_safe_presentation_and_widget_modes_are_enforced(qapp):
    from PySide6.QtCore import Qt

    from network_diagnostic.gui.widgets import SafeLabel, SafeTextBrowser

    label = SafeLabel("<b>not markup</b>")
    assert label.textFormat() is Qt.PlainText
    assert label.text() == "<b>not markup</b>"
    browser = SafeTextBrowser()
    assert browser.toPlainText() == ""
    assert browser.openLinks() is False
    assert browser.openExternalLinks() is False
    assert browser.isReadOnly() is True
    assert browser.acceptRichText() is False
    del label
    del browser
