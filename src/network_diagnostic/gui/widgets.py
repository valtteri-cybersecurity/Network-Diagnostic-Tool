"""Reusable plain-text Qt widgets and static Netrivux visual components."""

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QButtonGroup, QFrame, QGridLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton,
    QScrollArea, QSizePolicy, QTableView, QTextBrowser, QVBoxLayout, QWidget,
)

from network_diagnostic.gui.presentation import safe_text
from network_diagnostic.gui.resources import EMERALD_GREEN, icon, resource_path


class SafeLabel(QLabel):
    """A label that never interprets diagnostic text as markup or links."""

    def __init__(self, text="", parent=None) -> None:
        super().__init__(parent)
        self.setTextFormat(Qt.PlainText)
        self.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
        self.setWordWrap(True)
        self.set_safe_text(text)

    def set_safe_text(self, value) -> None:
        self.setText(safe_text(value))


class SafeTextBrowser(QTextBrowser):
    """Read-only, non-navigating plain-text display for untrusted structured data."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.setAcceptRichText(False)
        self.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)

    def set_safe_text(self, value) -> None:
        self.setPlainText(safe_text(value))


class Card(QFrame):
    def __init__(self, title="", parent=None, elevated=False) -> None:
        super().__init__(parent)
        if elevated:
            self.setObjectName("ElevatedCard")
        else:
            self.setObjectName("Card")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(16, 14, 16, 16)
        self.layout.setSpacing(10)
        self.title_label = None
        if title:
            self.title_label = QLabel(title)
            self.title_label.setObjectName("SectionTitle")
            self.layout.addWidget(self.title_label)


class MetricCard(Card):
    def __init__(self, label: str, value="—", parent=None) -> None:
        super().__init__("", parent, elevated=True)
        self.layout.setContentsMargins(12, 10, 12, 10)
        self.label = QLabel(label)
        self.label.setObjectName("MetricLabel")
        self.value = SafeLabel(value)
        self.value.setObjectName("MetricValue")
        self.detail = SafeLabel("")
        self.detail.setObjectName("SecondaryText")
        self.layout.addWidget(self.label)
        self.layout.addWidget(self.value)
        self.layout.addWidget(self.detail)

    def set_value(self, value, detail="") -> None:
        self.value.set_safe_text(value)
        self.detail.set_safe_text(detail)


class KeyValueList(QWidget):
    """Fixed keys with independently sanitized values."""

    def __init__(self, keys, parent=None) -> None:
        super().__init__(parent)
        self.layout = QGridLayout(self)
        self.layout.setContentsMargins(0, 0, 0, 0)
        self.layout.setHorizontalSpacing(18)
        self.layout.setVerticalSpacing(7)
        self.values = {}
        for row, key in enumerate(keys):
            label = QLabel(key)
            label.setObjectName("SecondaryText")
            value = SafeLabel("—")
            self.layout.addWidget(label, row, 0)
            self.layout.addWidget(value, row, 1)
            self.values[key] = value
        self.layout.setColumnStretch(1, 1)

    def set_value(self, key: str, value) -> None:
        self.values[key].set_safe_text(value)


class DataTable(QTableView):
    """Shared accessible model/view table; accepts QAbstractItemModel instances."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QTableView.SelectRows)
        self.setSelectionMode(QTableView.SingleSelection)
        self.setEditTriggers(QTableView.NoEditTriggers)
        self.setSortingEnabled(True)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.ElideMiddle)
        self.verticalHeader().setVisible(False)
        self.horizontalHeader().setStretchLastSection(True)
        self.setMinimumHeight(190)
        self.setAccessibleName("Diagnostic data table")


class StatusBadge(SafeLabel):
    def __init__(self, parent=None) -> None:
        super().__init__("Idle", parent)
        self.setObjectName("StatusBadge")
        self.setAlignment(Qt.AlignCenter)
        self.setTextInteractionFlags(Qt.NoTextInteraction)

    def set_status(self, text: str) -> None:
        self.set_safe_text(text)
        self.setAccessibleName("Diagnostic status: " + self.text())


class ProgressIndicator(QProgressBar):
    """Indeterminate unless a backend supplies an exact progress measurement."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setRange(0, 1)
        self.setValue(0)
        self.setFormat("Not started")
        self.setMaximumHeight(14)
        self.setTextVisible(False)

    def set_running(self, running: bool, phase="idle") -> None:
        if running:
            self.setRange(0, 0)
            self.setToolTip("Diagnostic work is active; exact progress is not available. Phase: " + phase)
            self.setAccessibleName("Diagnostic work active: " + phase)
        else:
            self.setRange(0, 1)
            self.setValue(0)
            self.setToolTip("No active diagnostic work")
            self.setAccessibleName("No active diagnostic work")


class EmptyState(Card):
    def __init__(self, text: str, parent=None) -> None:
        super().__init__("", parent)
        self.label = SafeLabel(text)
        self.label.setObjectName("SecondaryText")
        self.label.setAlignment(Qt.AlignCenter)
        self.layout.addWidget(self.label)


class NetworkGlobe(QWidget):
    """Decorative animated globe, explicitly not a measured network topology."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumSize(260, 150)
        self._timer_id = 0
        self._step = 0
        self.setAccessibleName("Decorative animated network globe")
        self.setAccessibleDescription("Slow visual decoration only; not measured network topology.")

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._timer_id == 0:
            self._timer_id = self.startTimer(250)
        self.update()

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        if self._timer_id != 0:
            self.killTimer(self._timer_id)
            self._timer_id = 0

    def timerEvent(self, event) -> None:
        self._step = (self._step + 1) % 360
        self.update()
        super().timerEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        width = self.width()
        height = self.height()
        radius = min(width * 0.42, height * 0.88)
        center_x = width * 0.55
        center_y = height * 1.02
        globe = QRectF(center_x - radius, center_y - radius, radius * 2, radius * 2)
        painter.setPen(QPen(QColor(0, 217, 111, 180), 1.4))
        painter.setBrush(QColor(0, 217, 111, 12))
        painter.drawEllipse(globe)
        painter.setPen(QPen(QColor(57, 255, 20, 80), 0.8))
        for fraction in (0.25, 0.5, 0.75):
            inset = radius * fraction * 0.55
            painter.drawEllipse(globe.adjusted(inset, 0, -inset, 0))
        for fraction in (0.28, 0.52, 0.74):
            y = globe.top() + globe.height() * fraction
            line_height = radius * 0.20
            painter.drawEllipse(QRectF(globe.left(), y - line_height / 2, globe.width(), line_height))
        painter.setBrush(Qt.NoBrush)
        painter.setPen(QPen(QColor(0, 217, 111, 190), 1.2))
        sweep = (self._step * 16) % 5760
        painter.drawArc(globe, sweep, 480)
        painter.setPen(QPen(QColor(57, 255, 20, 90), 0.8))
        painter.drawArc(globe, (sweep + 960) % 5760, 480)
        nodes = ((0.23, 0.29), (0.41, 0.19), (0.62, 0.26), (0.75, 0.43), (0.48, 0.48), (0.29, 0.60), (0.61, 0.66))
        points = []
        for index, position in enumerate(nodes):
            x_fraction, y_fraction = position
            x = globe.left() + globe.width() * x_fraction
            y = globe.top() + globe.height() * y_fraction
            points.append((x, y))
            phase = (self._step + index * 24) % 360
            radius_offset = 2.0 + 1.6 * ((phase / 360.0) * 2 - 1)
            alpha = 150 + int(70 * ((phase / 360.0) * 2 - 1))
            painter.setBrush(QColor(57, 255, 20, alpha))
            painter.setPen(QPen(QColor(228, 237, 230, 180), 1))
            painter.drawEllipse(QRectF(x - radius_offset, y - radius_offset, radius_offset * 2, radius_offset * 2))
        painter.setPen(QPen(QColor(57, 255, 20, 110), 1))
        painter.setBrush(Qt.NoBrush)
        dash = self._step % 24
        pen = QPen(QColor(57, 255, 20, 110), 1)
        pen.setDashPattern((2, 2))
        pen.setDashOffset(dash)
        painter.setPen(pen)
        for first, second in ((0, 2), (2, 3), (0, 4), (4, 3), (1, 4), (4, 6), (5, 6)):
            start = points[first]
            end = points[second]
            path = QPainterPath(QPointF(start[0], start[1]))
            control_x = (start[0] + end[0]) / 2
            control_y = min(start[1], end[1]) - 24
            path.quadTo(control_x, control_y, end[0], end[1])
            painter.drawPath(path)
        painter.end()
        super().paintEvent(event)


class AnimatedBrandLogo(QWidget):
    """Scalable local-vector Netrivux logo with a slow N-symbol shimmer."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._timer_id = 0
        self._step = 0
        self._renderer = QSvgRenderer(resource_path("icons/netrivux-logo.svg"))
        self.setFixedSize(520, 121)
        self.setAccessibleName("Netrivux logo")
        self.setAccessibleDescription("Netrivux brand logo with a decorative green N shimmer")

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._timer_id == 0:
            self._timer_id = self.startTimer(250)
        self.update()

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        if self._timer_id != 0:
            self.killTimer(self._timer_id)
            self._timer_id = 0

    def timerEvent(self, event) -> None:
        self._step = (self._step + 1) % 180
        self.update()
        super().timerEvent(event)

    def _symbol_path(self) -> QPainterPath:
        scale = self.height() / 130.0
        path = QPainterPath(QPointF(8 * scale, 96 * scale))
        points = (
            (42, 20), (67, 83), (91, 13), (116, 88), (146, 28),
            (124, 105), (93, 105), (68, 54), (49, 105), (8, 96),
        )
        for x, y in points:
            path.lineTo(x * scale, y * scale)
        path.closeSubpath()
        return path

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        bounds = QRectF(0, 0, self.width(), self.height())
        self._renderer.render(painter, bounds)

        path = self._symbol_path()
        painter.save()
        painter.setClipPath(path)
        sweep_scale = self.height() / 130.0
        band_x = -40 + (self._step / 180.0) * (self.width() / sweep_scale + 90)
        shimmer = QLinearGradient((band_x - 34) * sweep_scale, 0, (band_x + 34) * sweep_scale, self.height())
        shimmer.setColorAt(0.0, QColor(255, 255, 255, 0))
        shimmer.setColorAt(0.5, QColor(233, 255, 226, 150))
        shimmer.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.setPen(Qt.NoPen)
        painter.setBrush(shimmer)
        painter.drawRect(self.rect())
        painter.restore()
        painter.end()
        super().paintEvent(event)


class HeroBanner(QFrame):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("HeroBanner")
        self.setMinimumHeight(190)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(24, 12, 12, 12)
        text_column = QVBoxLayout()
        self.logo = AnimatedBrandLogo()
        self.logo.setToolTip("Netrivux — Network Diagnostics & Analysis")
        subtitle = QLabel("N E T W O R K   D I A G N O S T I C S   &   A N A L Y S I S")
        subtitle.setObjectName("HeroSubtitle")
        workflow = QLabel("Collect   •   Analyze   •   Correlate   •   Report")
        workflow.setObjectName("HeroSubtitle")
        decoration = QLabel("Decorative visualization — not measured network topology")
        decoration.setObjectName("SecondaryText")
        text_column.addWidget(self.logo, 0, Qt.AlignLeft)
        text_column.addWidget(subtitle)
        text_column.addWidget(workflow)
        text_column.addWidget(decoration)
        layout.addLayout(text_column, 3)
        self.globe = NetworkGlobe()
        layout.addWidget(self.globe, 2)

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(QColor(57, 255, 20, 45), 1))
        for index in range(7):
            y = 20 + index * 25
            painter.drawLine(10, y, self.width() - 10, y)
        for index in range(12):
            x = 20 + index * 90
            painter.drawLine(x, 5, x, self.height() - 5)
        painter.setPen(QPen(QColor(EMERALD_GREEN), 1.3))
        painter.drawLine(16, self.height() - 4, self.width() // 2, self.height() - 4)
        painter.end()


class NavigationSidebar(QFrame):
    navigate = Signal(str)
    collapse_changed = Signal(bool)

    ITEMS = (
        ("home", "Home", "home"),
        ("diagnostics", "Diagnostics", "diagnostics"),
        ("analysis", "Analysis", "analysis"),
        ("tools", "Network Tools", "tools"),
        ("interfaces", "Interfaces", "interfaces"),
        ("routing", "Routing", "routing"),
        ("dns", "DNS", "dns"),
        ("security", "Security Center", "security"),
        ("reports", "Reports", "reports"),
        ("settings", "Settings", "settings"),
        ("about", "About", "about"),
    )

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.collapsed = False
        self._pulse_timer_id = 0
        self._pulse_step = 0
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(9, 14, 9, 12)
        self.layout.setSpacing(5)
        brand_row = QHBoxLayout()
        self.brand_icon = QLabel()
        self.brand_icon.setPixmap(icon("app").pixmap(42, 42))
        self.brand_icon.setAccessibleName("Netrivux")
        self.brand_label = QLabel("Netrivux")
        self.brand_label.setObjectName("PageTitle")
        brand_row.addWidget(self.brand_icon)
        brand_row.addWidget(self.brand_label)
        brand_row.addStretch()
        self.layout.addLayout(brand_row)
        self.subtitle = QLabel("NETWORK DIAGNOSTICS\n& ANALYSIS")
        self.subtitle.setObjectName("BrandSubtitle")
        self.subtitle.setAlignment(Qt.AlignCenter)
        self.layout.addWidget(self.subtitle)
        self.toggle = QPushButton(icon("menu"), "Collapse navigation")
        self.toggle.setAccessibleName("Collapse navigation")
        self.toggle.clicked.connect(self.toggle_collapsed)
        self.layout.addWidget(self.toggle)
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.buttons = {}
        for key, label, icon_name in self.ITEMS:
            button = QPushButton(icon(icon_name), label)
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setToolTip(label)
            button.setAccessibleName(label + " view")
            button.clicked.connect(self._make_navigation_slot(key))
            self.group.addButton(button)
            self.layout.addWidget(button)
            self.buttons[key] = button
        self.layout.addStretch()
        self.setCurrent("home")
        self._update_width()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._pulse_timer_id == 0:
            self._pulse_timer_id = self.startTimer(250)
        self._apply_active_pulse()

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        if self._pulse_timer_id != 0:
            self.killTimer(self._pulse_timer_id)
            self._pulse_timer_id = 0

    def timerEvent(self, event) -> None:
        self._pulse_step = (self._pulse_step + 1) % 4
        self._apply_active_pulse()
        super().timerEvent(event)

    def _apply_active_pulse(self) -> None:
        button = self.group.checkedButton()
        if button is None:
            return
        phase = self._pulse_step % 4
        button.setProperty("pulse", phase)
        style = button.style()
        style.unpolish(button)
        style.polish(button)

    def _make_navigation_slot(self, key: str):
        def activate() -> None:
            self.setCurrent(key)
            self.navigate.emit(key)
        return activate

    def setCurrent(self, key: str) -> None:
        self._pulse_step = 0
        self.buttons[key].setChecked(True)
        self._apply_active_pulse()

    def toggle_collapsed(self) -> None:
        self.set_collapsed(not self.collapsed)

    def set_collapsed(self, collapsed: bool) -> None:
        self.collapsed = collapsed
        self.brand_label.setVisible(not collapsed)
        self.subtitle.setVisible(not collapsed)
        for key, label, unused in self.ITEMS:
            button = self.buttons[key]
            if collapsed:
                button.setText("")
            else:
                button.setText(label)
        if collapsed:
            self.toggle.setText("")
            self.toggle.setAccessibleName("Expand navigation")
            self.toggle.setToolTip("Expand navigation")
        else:
            self.toggle.setText("Collapse navigation")
            self.toggle.setAccessibleName("Collapse navigation")
            self.toggle.setToolTip("Collapse navigation")
        self._update_width()
        self.collapse_changed.emit(collapsed)

    def _update_width(self) -> None:
        if self.collapsed:
            self.setFixedWidth(66)
        else:
            self.setFixedWidth(210)


class EdgeGlow(QWidget):
    """Faint decorative green rays travelling along the window edge."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._timer_id = 0
        self._step = 0
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WA_NoSystemBackground)
        self.setAccessibleName("Decorative window edge glow")
        self.setAccessibleDescription("Slow visual decoration along the window border")

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._timer_id == 0:
            self._timer_id = self.startTimer(250)
        self.update()

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        if self._timer_id != 0:
            self.killTimer(self._timer_id)
            self._timer_id = 0

    def timerEvent(self, event) -> None:
        self._step = (self._step + 1) % 360
        self.update()
        super().timerEvent(event)

    def _draw_segment(self, painter, horizontal, start, end, fixed, reverse=False) -> None:
        if start == end:
            return
        first = QPointF(start, fixed)
        second = QPointF(end, fixed)
        if not horizontal:
            first = QPointF(fixed, start)
            second = QPointF(fixed, end)
        if reverse:
            first, second = second, first
        gradient = QLinearGradient(first, second)
        gradient.setColorAt(0.0, QColor(57, 255, 20, 0))
        gradient.setColorAt(0.5, QColor(57, 255, 20, 72))
        gradient.setColorAt(1.0, QColor(57, 255, 20, 0))
        painter.setPen(QPen(QBrush(gradient), 3))
        painter.drawLine(first, second)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        width = self.width()
        height = self.height()
        perimeter = 2 * (width + height)
        if perimeter <= 0:
            painter.end()
            super().paintEvent(event)
            return
        for index in range(3):
            position = ((self._step / 360.0) + index / 3.0) * perimeter
            position = position % perimeter
            segment_start = max(position - 110, 0)
            segment_end = min(position + 110, perimeter)
            if position < width:
                self._draw_segment(painter, True, segment_start, min(segment_end, width), 1)
            if width <= position < width + height:
                local_start = max(segment_start - width, 0)
                local_end = min(segment_end - width, height)
                self._draw_segment(painter, False, local_start, local_end, width - 1)
            if width + height <= position < 2 * width + height:
                local_start = max(segment_start - width - height, 0)
                local_end = min(segment_end - width - height, width)
                self._draw_segment(painter, True, local_start, local_end, height - 1, True)
            if 2 * width + height <= position:
                local_start = max(segment_start - 2 * width - height, 0)
                local_end = min(segment_end - 2 * width - height, height)
                self._draw_segment(painter, False, local_start, local_end, 1, True)
        painter.setPen(QPen(QColor(57, 255, 20, 26), 1))
        painter.setBrush(Qt.NoBrush)
        painter.drawRect(0, 0, width - 1, height - 1)
        painter.end()
        super().paintEvent(event)


class ViewPage(QWidget):
    """A scrollable view with common title and state text."""

    def __init__(self, title: str, description: str, parent=None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.content = QWidget()
        self.layout = QVBoxLayout(self.content)
        self.layout.setContentsMargins(20, 18, 20, 20)
        self.layout.setSpacing(14)
        self.title = QLabel(title)
        self.title.setObjectName("PageTitle")
        self.description = SafeLabel(description)
        self.description.setObjectName("SecondaryText")
        self.layout.addWidget(self.title)
        self.layout.addWidget(self.description)
        self.scroll.setWidget(self.content)
        outer.addWidget(self.scroll)
        self.setAccessibleName(title + " view")

    def refresh(self) -> None:
        """Update from central state in concrete views."""


def add_button_row(layout, buttons) -> None:
    row = QHBoxLayout()
    for button in buttons:
        row.addWidget(button)
    row.addStretch()
    layout.addLayout(row)
