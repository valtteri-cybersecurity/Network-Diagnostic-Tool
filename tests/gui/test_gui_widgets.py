"""Offscreen widget lifecycle and lightweight rendering tests."""

from PySide6.QtCore import QEvent, QRect, QTimerEvent
from PySide6.QtGui import QHideEvent, QImage, QPainter, QPaintEvent, QShowEvent
from PySide6.QtWidgets import QApplication, QPushButton, QVBoxLayout

from network_diagnostic.gui.widgets import (
    AnimatedBrandLogo, EdgeGlow, EmptyState, NavigationSidebar, NetworkGlobe,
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
    assert layout.count() == 2


def test_globe_and_logo_timers_render_and_stop(qtbot):
    for widget in (NetworkGlobe(), AnimatedBrandLogo()):
        qtbot.addWidget(widget)
        with qtbot.waitExposed(widget):
            widget.show()
        assert widget._timer_id != 0
        previous = widget._step
        widget.timerEvent(QTimerEvent(0))
        assert widget._step != previous
        widget.repaint()
        QApplication.processEvents()
        widget.hide()
        assert widget._timer_id == 0
        widget.hideEvent(QHideEvent())
        widget.showEvent(QShowEvent())
        assert widget._timer_id != 0
        widget.hide()


def test_navigation_pulse_toggle_and_empty_selection(qtbot):
    sidebar = NavigationSidebar()
    qtbot.addWidget(sidebar)
    with qtbot.waitExposed(sidebar):
        sidebar.show()
    previous = sidebar._pulse_step
    sidebar.timerEvent(QTimerEvent(0))
    assert sidebar._pulse_step != previous
    sidebar.toggle.click()
    assert sidebar.collapsed is True
    sidebar.toggle.click()
    assert sidebar.collapsed is False
    sidebar.group.setExclusive(False)
    for button in sidebar.buttons.values():
        button.setChecked(False)
    sidebar._apply_active_pulse()
    sidebar.hide()
    assert sidebar._pulse_timer_id == 0
    sidebar.hideEvent(QHideEvent())


def test_edge_glow_all_border_segments_and_empty_segment(qtbot):
    glow = EdgeGlow()
    glow.resize(400, 300)
    qtbot.addWidget(glow)
    with qtbot.waitExposed(glow):
        glow.show()
    for step in (0, 90, 180, 270, 359):
        glow._step = step
        glow.paintEvent(QPaintEvent(QRect(0, 0, 400, 300)))
    previous = glow._step
    glow.timerEvent(QTimerEvent(0))
    assert glow._step != previous
    glow.hide()
    assert glow._timer_id == 0
    glow.hideEvent(QHideEvent())

    image = QImage(20, 20, QImage.Format_ARGB32)
    painter = QPainter(image)
    glow._draw_segment(painter, True, 4, 4, 1)
    glow._draw_segment(painter, False, 2, 10, 1, True)
    painter.end()
