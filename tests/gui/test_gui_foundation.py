"""Netrivux startup, theme, navigation, layout and design-system tests."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication

from network_diagnostic.gui.resources import load_theme, resource_path
from network_diagnostic.gui.state import RunState


def test_application_startup_theme_and_local_resources(qtbot):
    from network_diagnostic.gui.app import create_application
    from network_diagnostic.gui.main_window import MainWindow
    from network_diagnostic.gui.state import ApplicationState

    application = create_application(["netrivux-test"])
    state = ApplicationState()
    window = MainWindow(state)
    qtbot.addWidget(window)
    with qtbot.waitExposed(window):
        window.show()

    assert window.windowTitle().startswith("Netrivux")
    assert not window.windowIcon().isNull()
    assert load_theme().count("#39FF14") >= 1
    assert resource_path("neon_dark.qss").endswith("neon_dark.qss")
    assert window.sidebar.buttons["home"].isChecked()
    assert window.views["home"].hero.globe._timer_id != 0
    assert window.views["home"].hero.globe.accessibleDescription().startswith("Slow visual decoration")


def test_all_views_exist_and_navigation_buttons_switch_pages(qtbot, main_window):
    expected = (
        "home", "diagnostics", "analysis", "tools", "interfaces", "routing", "dns", "security",
        "reports", "settings", "about",
    )
    assert tuple(main_window.views.keys()) == expected
    for key in expected:
        button = main_window.sidebar.buttons[key]
        assert button.accessibleName() == expected_titles(key) + " view"
        button.click()
        assert main_window.stack.currentWidget() is main_window.views[key]
        assert main_window.header_title.text() == expected_titles(key)
        assert button.isChecked()


def expected_titles(key):
    titles = {
        "home": "Home", "diagnostics": "Diagnostics", "analysis": "Analysis", "tools": "Network Tools",
        "interfaces": "Interfaces", "routing": "Routing", "dns": "DNS", "security": "Security Center",
        "reports": "Reports", "settings": "Settings", "about": "About",
    }
    return titles[key]


def test_home_reference_structure_and_initial_empty_state(qtbot, main_window):
    with qtbot.waitExposed(main_window):
        main_window.show()
    home = main_window.views["home"]
    assert home.hero.isVisible()
    assert home.status_badge.text() == "Idle"
    assert home.status_values.values["Findings"].text() == "—"
    assert home.status_values.values["Snapshot"].text() == "—"
    assert home.latest_status.text() == "No diagnostics run yet"
    assert "No automatic fixes or health score." in home.findings_note.text()
    assert home.run_button.isEnabled()
    assert home.run_button.text() == "▶  Run full diagnostic"
    assert not home.cancel_button.isEnabled()
    assert not hasattr(home, "export_button")
    for metric in home.system_metrics.values():
        assert metric.value.text() == "—"


def test_resolutions_keep_navigation_and_critical_home_components_visible(qtbot, main_window):
    with qtbot.waitExposed(main_window):
        main_window.show()
    for width, height in ((1280, 720), (1920, 1080), (3840, 2160)):
        main_window.resize(width, height)
        QApplication.processEvents()
        assert main_window.sidebar.isVisible()
        assert main_window.header.isVisible()
        assert main_window.views["home"].hero.isVisible()
        assert not main_window.views["home"].hero.logo.visibleRegion().isEmpty()
        assert not main_window.views["home"].run_button.visibleRegion().isEmpty()
        for button in main_window.sidebar.buttons.values():
            assert not button.visibleRegion().isEmpty()
    main_window.resize(1440, 900)


def test_compact_navigation_and_settings_are_not_sensitive(qtbot, main_window, fake_settings):
    settings = main_window.views["settings"]
    settings.compact_sidebar.setChecked(True)
    QApplication.processEvents()
    assert main_window.sidebar.collapsed is True
    assert main_window.sidebar.width() == 66
    assert main_window.sidebar.brand_label.isHidden()
    assert ("ui/compact_sidebar", True) in fake_settings.saved
    for key, unused in fake_settings.saved:
        assert not key.startswith("snapshot")
        assert not key.startswith("hostname")

    settings.compact_sidebar.setChecked(False)
    QApplication.processEvents()
    assert main_window.sidebar.width() == 210
    assert main_window.sidebar.buttons["home"].text() == "Home"


def test_decorative_globe_animation_stops_when_hidden(qtbot, main_window):
    home = main_window.views["home"]
    with qtbot.waitExposed(main_window):
        main_window.show()
    assert home.hero.globe._timer_id != 0
    main_window.views["settings"].decorative_globe.setChecked(False)
    QApplication.processEvents()
    assert home.hero.globe.isHidden()
    assert home.hero.globe._timer_id == 0
    main_window.views["settings"].decorative_globe.setChecked(True)
    QApplication.processEvents()
    assert home.hero.globe._timer_id != 0


def test_navigation_has_keyboard_focus_and_visible_state(qtbot, main_window):
    with qtbot.waitExposed(main_window):
        main_window.show()
    for button in main_window.sidebar.buttons.values():
        assert button.focusPolicy() is Qt.StrongFocus
    main_window.sidebar.buttons["analysis"].setFocus()
    QApplication.processEvents()
    assert main_window.sidebar.buttons["analysis"].hasFocus()
    assert "QPushButton:focus" in load_theme()


def test_full_and_local_diagnostic_options_are_backend_contract_shaped(qtbot, main_window):
    from network_diagnostic.gui.views.diagnostics import comprehensive_options, local_diagnostic_options

    options = comprehensive_options(45)
    assert options["time_budget"] == 45
    assert len(options["ping_targets"]) <= 4
    assert len(options["address_hostnames"]) <= 4
    for name, value in options.items():
        if name.startswith("include_"):
            assert value is True
    options = local_diagnostic_options(30)
    assert options["ping_targets"] == ()
    assert options["address_hostnames"] == ()
    assert options["include_dns_query"] is False
    assert options["include_dns_latency"] is False
    assert options["include_local_addresses"] is True
    assert not hasattr(main_window.views["diagnostics"], "run_button")
    assert not hasattr(main_window.views["diagnostics"], "ping_checks")


def test_state_publish_rejects_stale_generation(app_state, job_result):
    app_state.generation = 10
    assert app_state.publish(9, RunState.COMPLETED, result=job_result) is False
    assert app_state.result is None
    assert app_state.publish(10, RunState.COMPLETED, result=job_result) is True
    assert app_state.result is job_result


def test_close_is_ignored_when_user_refuses(qtbot, main_window, monkeypatch):
    from network_diagnostic.gui import main_window as main_window_module
    from PySide6.QtWidgets import QMessageBox

    main_window.state.set_running("collection")

    def refuse(*arguments):
        return QMessageBox.No

    monkeypatch.setattr(main_window_module.QMessageBox, "question", staticmethod(refuse))
    event = QCloseEvent()
    main_window.closeEvent(event)
    assert not event.isAccepted()
    assert main_window._closing is False
