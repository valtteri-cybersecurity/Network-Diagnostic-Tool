"""Offscreen widget lifecycle and lightweight rendering tests."""

from PySide6.QtCore import QTimerEvent
from PySide6.QtGui import QHideEvent, QShowEvent
from PySide6.QtWidgets import QApplication, QPushButton, QVBoxLayout

from network_diagnostic.gui.widgets import (
    BrandLogo, EmptyState, NavigationSidebar, NetworkGlobe,
    ProgressIndicator, add_button_row,
)


def test_empty_state_progress_and_button_row(qtbot):
    empty = EmptyState("Nothing available")
    qtbot.addWidget(empty)
    assert empty.label.text() == "Nothing available"
    progress = ProgressIndicator()
    qtbot.addWidget(progress)
    progress.set_running(True, "analysis")
    assert "analysis" in progress.accessibleName()
    progress.set_running(False)
    assert progress.maximum() == 1

    layout = QVBoxLayout()
    first = QPushButton("First")
    second = QPushButton("Second")
    qtbot.addWidget(first)
    qtbot.addWidget(second)
    add_button_row(layout, (first, second))
    assert layout.count() == 1
    assert layout.itemAt(0).layout().count() == 3


def test_globe_rotation_traffic_render_and_timer_lifecycle(qtbot):
    globe = NetworkGlobe()
    qtbot.addWidget(globe)
    with qtbot.waitExposed(globe):
        globe.show()
    assert globe._timer_id != 0
    previous = globe._step
    globe.timerEvent(QTimerEvent(0))
    assert globe._step != previous
    globe.repaint()
    QApplication.processEvents()
    assert "simulated traffic" in globe.accessibleDescription()
    assert "not measured network topology" in globe.accessibleDescription()
    globe.hide()
    assert globe._timer_id == 0
    globe.hideEvent(QHideEvent())
    globe.showEvent(QShowEvent())
    assert globe._timer_id != 0
    globe.hide()


def test_static_logo_renders_without_animation(qtbot):
    logo = BrandLogo()
    qtbot.addWidget(logo)
    with qtbot.waitExposed(logo):
        logo.show()
    logo.repaint()
    QApplication.processEvents()
    assert logo.accessibleDescription() == "Netrivux brand logo"
    assert not hasattr(logo, "_timer_id")


def test_navigation_toggle_and_selection(qtbot):
    sidebar = NavigationSidebar()
    qtbot.addWidget(sidebar)
    with qtbot.waitExposed(sidebar):
        sidebar.show()
    sidebar.toggle.click()
    assert sidebar.collapsed is True
    sidebar.toggle.click()
    assert sidebar.collapsed is False
    sidebar.group.setExclusive(False)
    for button in sidebar.buttons.values():
        button.setChecked(False)
    sidebar.setCurrent("analysis")
    assert sidebar.buttons["analysis"].isChecked()
