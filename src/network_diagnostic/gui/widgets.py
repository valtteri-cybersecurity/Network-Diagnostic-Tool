"""Reusable plain-text Qt widgets and static Netrivux visual components."""

from math import cos, radians, sin

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen, QRadialGradient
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
    """Slow decorative rotating globe with simulated traffic, never measured data."""

    LAND_POINTS = (
        (-125, 42), (-105, 28), (-92, 12), (-76, -12), (-62, -28),
        (-38, 52), (-18, 38), (-8, 12), (12, 4), (25, -20),
        (42, 48), (62, 32), (82, 22), (105, 42), (128, 8), (142, -24),
    )

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumSize(260, 150)
        self._timer_id = 0
        self._step = 0
        self.setAccessibleName("Decorative rotating network globe")
        self.setAccessibleDescription(
            "Slow visual decoration with simulated traffic; not measured network topology or network activity."
        )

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
        self._step = (self._step + 1) % 720
        self.update()
        super().timerEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        radius = min(self.width() * 0.34, self.height() * 0.43)
        center_x = self.width() * 0.5
        center_y = self.height() * 0.5
        rotation = radians(self._step * 0.5)
        globe = QRectF(center_x - radius, center_y - radius, radius * 2, radius * 2)

        sphere = QRadialGradient(center_x - radius * 0.35, center_y - radius * 0.4, radius * 1.8)
        sphere.setColorAt(0.0, QColor(24, 86, 45))
        sphere.setColorAt(0.55, QColor(8, 38, 22))
        sphere.setColorAt(1.0, QColor(3, 15, 9))
        painter.setPen(QPen(QColor(57, 255, 20, 190), 1.2))
        painter.setBrush(sphere)
        painter.drawEllipse(globe)

        painter.save()
        clip_path = QPainterPath()
        clip_path.addEllipse(globe)
        painter.setClipPath(clip_path)
        painter.setBrush(Qt.NoBrush)
        painter.setPen(QPen(QColor(0, 217, 111, 70), 0.65))
        for fraction in (-0.66, -0.33, 0.0, 0.33, 0.66):
            y = center_y + radius * fraction
            painter.drawLine(QPointF(center_x - radius, y), QPointF(center_x + radius, y))
        for offset in (0, 60, 120):
            angle = rotation + radians(offset)
            meridian_width = abs(cos(angle)) * radius
            meridian = QRectF(center_x - meridian_width, center_y - radius, meridian_width * 2, radius * 2)
            painter.drawEllipse(meridian)
        painter.restore()

        for longitude, latitude in self.LAND_POINTS:
            lon = radians(longitude) + rotation
            lat = radians(latitude)
            visibility = cos(lat) * cos(lon)
            if visibility <= 0:
                continue
            x = center_x + radius * cos(lat) * sin(lon)
            y = center_y - radius * sin(lat)
            point_size = 2.0 + visibility * 2.2
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(57, 255, 20, 90 + int(visibility * 120)))
            painter.drawEllipse(QRectF(x - point_size / 2, y - point_size / 2, point_size, point_size))

        painter.setPen(Qt.NoPen)
        for index in range(6):
            angle = rotation + radians(index * 60)
            for trail in range(4):
                trail_angle = angle - trail * 0.055
                x = center_x + radius * 1.16 * cos(trail_angle)
                y = center_y + radius * 0.72 * sin(trail_angle)
                size = 4.2 - trail * 0.65
                alpha = 220 - trail * 45
                painter.setBrush(QColor(57, 255, 20, alpha))
                painter.drawEllipse(QRectF(x - size / 2, y - size / 2, size, size))

        painter.end()
        super().paintEvent(event)


class BrandLogo(QWidget):
    """Scalable static Netrivux SVG logo."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._renderer = QSvgRenderer(resource_path("icons/netrivux-logo.svg"))
        self.setFixedSize(520, 121)
        self.setAccessibleName("Netrivux logo")
        self.setAccessibleDescription("Netrivux brand logo")

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        bounds = QRectF(0, 0, self.width(), self.height())
        self._renderer.render(painter, bounds)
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
        self.logo = BrandLogo()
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

    def _make_navigation_slot(self, key: str):
        def activate() -> None:
            self.setCurrent(key)
            self.navigate.emit(key)
        return activate

    def setCurrent(self, key: str) -> None:
        self.buttons[key].setChecked(True)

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
