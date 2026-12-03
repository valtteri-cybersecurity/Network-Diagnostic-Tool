"""Netrivux main window, navigation, privacy dialogs and controlled close flow."""

from PySide6.QtCore import QSettings, Qt, QTimer
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QLabel, QMainWindow, QMessageBox, QPushButton,
    QStackedWidget, QStatusBar, QVBoxLayout, QWidget,
)

from network_diagnostic.gui.controller import DiagnosticController
from network_diagnostic.gui.resources import icon
from network_diagnostic.gui.state import ApplicationState
from network_diagnostic.gui.views.analysis import AnalysisView
from network_diagnostic.gui.views.diagnostics import DiagnosticsView
from network_diagnostic.gui.views.home import HomeView
from network_diagnostic.gui.views.misc import AboutView, SettingsView
from network_diagnostic.gui.views.network import (
    DnsView, InterfacesView, NetworkToolsView, RoutingView, SecurityCenterView,
)
from network_diagnostic.gui.views.reports import ReportsView
from network_diagnostic.gui.widgets import EdgeGlow, NavigationSidebar, StatusBadge


class MainWindow(QMainWindow):
    """Compose views without embedding collection, parsing or analysis logic."""

    def __init__(self, state=None, controller=None, parent=None) -> None:
        super().__init__(parent)
        self.state = state
        if self.state is None:
            self.state = ApplicationState()
        self.controller = controller
        if self.controller is None:
            self.controller = DiagnosticController(self.state)
        if self.controller.parent() is None:
            self.controller.setParent(self)
        self._close_allowed = False
        self._closing = False
        self.settings = QSettings("NetworkDiagnosticTool", "Netrivux")
        self.setWindowTitle("Netrivux — Network Diagnostics & Analysis")
        self.setWindowIcon(icon("app"))
        self.setMinimumSize(960, 600)
        self.resize(1440, 900)

        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.sidebar = NavigationSidebar()
        root.addWidget(self.sidebar)
        right = QFrame()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)
        self.header = QFrame()
        self.header.setObjectName("Header")
        self.header.setMinimumHeight(62)
        header_layout = QHBoxLayout(self.header)
        header_layout.setContentsMargins(20, 8, 20, 8)
        title_column = QVBoxLayout()
        self.header_title = QLabel("Home")
        self.header_title.setObjectName("SectionTitle")
        self.breadcrumb = QLabel("Overview  •  Diagnostics  •  Analysis  •  Network evidence")
        self.breadcrumb.setObjectName("Breadcrumb")
        title_column.addWidget(self.header_title)
        title_column.addWidget(self.breadcrumb)
        header_layout.addLayout(title_column)
        header_layout.addStretch()
        self.backend_badge = StatusBadge()
        self.backend_badge.set_status("Backend: Ready")
        header_layout.addWidget(self.backend_badge)
        right_layout.addWidget(self.header)
        self.stack = QStackedWidget()
        right_layout.addWidget(self.stack, 1)
        root.addWidget(right, 1)
        self.setCentralWidget(central)
        self.edge_glow = EdgeGlow(self)
        self.edge_glow.setGeometry(0, 0, self.width(), self.height())
        self.edge_glow.raise_()
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("Ready. No diagnostics have been started.")

        self.views = {
            "home": HomeView(self.state),
            "diagnostics": DiagnosticsView(self.state),
            "analysis": AnalysisView(self.state),
            "tools": NetworkToolsView(self.state),
            "interfaces": InterfacesView(self.state),
            "routing": RoutingView(self.state),
            "dns": DnsView(self.state),
            "security": SecurityCenterView(self.state),
            "reports": ReportsView(self.state),
            "settings": SettingsView(self.state),
            "about": AboutView(self.state),
        }
        self.titles = {
            "home": "Home", "diagnostics": "Diagnostics", "analysis": "Analysis", "tools": "Network Tools",
            "interfaces": "Interfaces", "routing": "Routing", "dns": "DNS", "security": "Security Center",
            "reports": "Reports", "settings": "Settings", "about": "About",
        }
        for key, view in self.views.items():
            self.stack.addWidget(view)
            view.setAccessibleName(self.titles[key] + " view")
        self._connect_actions()
        self._load_settings()
        self.navigate("home")
        self.controller.close_ready.connect(self._finish_close)
        self.controller.export_finished.connect(self._export_finished)
        self.state.run_changed.connect(self._state_updated)
        self.state.result_changed.connect(self._result_updated)
        self.state.notice.connect(self.statusBar().showMessage)

    def _connect_actions(self) -> None:
        self.sidebar.navigate.connect(self.navigate)
        home = self.views["home"]
        diagnostics = self.views["diagnostics"]
        tools = self.views["tools"]
        home.run_requested.connect(self._run_configured_diagnostics)
        home.navigate_requested.connect(self.navigate)
        home.export_requested.connect(self.export_current_report)
        diagnostics.run_requested.connect(self._start_diagnostics)
        diagnostics.cancel_requested.connect(self.controller.cancel)
        tools.run_requested.connect(self._start_diagnostics)
        tools.cancel_requested.connect(self.controller.cancel)
        self.views["reports"].export_requested.connect(self.export_current_report)
        settings = self.views["settings"]
        settings.budget_changed.connect(self._budget_changed)
        settings.sidebar_changed.connect(self._sidebar_changed)
        settings.decoration_changed.connect(self._decoration_changed)

    def _load_settings(self) -> None:
        settings_view = self.views["settings"]
        collapsed = self.settings.value("ui/compact_sidebar", False, type=bool)
        decorative = self.settings.value("ui/decorative_globe", True, type=bool)
        budget = self.settings.value("diagnostics/time_budget", 30, type=int)
        if not 1 <= budget <= 600:
            budget = 30
        settings_view.time_budget.setValue(budget)
        settings_view.compact_sidebar.setChecked(collapsed)
        settings_view.decorative_globe.setChecked(decorative)
        self.sidebar.set_collapsed(collapsed)
        self.views["home"].hero.globe.setVisible(decorative)
        self.views["diagnostics"].time_budget.setValue(budget)

    def navigate(self, key: str) -> None:
        if key not in self.views or self._closing:
            return
        self.stack.setCurrentWidget(self.views[key])
        self.sidebar.setCurrent(key)
        self.header_title.setText(self.titles[key])
        self.views[key].refresh()
        self.views[key].setFocus(Qt.OtherFocusReason)

    def _run_configured_diagnostics(self) -> None:
        self._start_diagnostics(self.views["diagnostics"].options())

    def _start_diagnostics(self, options: dict) -> None:
        started = self.controller.start(**options)
        if started:
            self.statusBar().showMessage("Diagnostic work started. The interface remains responsive; cancellation is cooperative.")
        self._state_updated()

    def _state_updated(self) -> None:
        if self._closing:
            self.backend_badge.set_status("Backend: Closing safely")
        elif self.controller.exporting:
            self.backend_badge.set_status("Backend: Exporting")
        elif self.state.active:
            self.backend_badge.set_status("Backend: Busy — " + self.state.phase)
        else:
            self.backend_badge.set_status("Backend: Ready")
        self.views["home"].refresh()
        self.views["diagnostics"].refresh()
        self.views["tools"].refresh()
        self.views["reports"].refresh()

    def _result_updated(self) -> None:
        for view in self.views.values():
            view.refresh()
        self._state_updated()

    def export_current_report(self) -> None:
        if self.state.result is None or self.state.active or self._closing:
            self.statusBar().showMessage("No completed in-memory result is available for export.")
            return
        warning = QMessageBox(self)
        warning.setIcon(QMessageBox.Warning)
        warning.setWindowTitle("Sensitive network data — confirm export")
        warning.setTextFormat(Qt.PlainText)
        warning.setText(
            "The JSON export is not anonymized. It can contain local and public IP addresses, MAC-derived IPv6 "
            "information, gateways, DNS servers, hostnames, listening addresses and ports, and system details.\n\n"
            "Store and share the file only with appropriate protection. Netrivux never uploads it automatically."
        )
        warning.setStandardButtons(QMessageBox.Yes | QMessageBox.Cancel)
        warning.button(QMessageBox.Yes).setText("Continue to file choice")
        warning.setDefaultButton(QMessageBox.Cancel)
        if warning.exec_() != QMessageBox.Yes:
            return
        filename, selected_filter = QFileDialog.getSaveFileName(
            self, "Export current diagnostic report", "netrivux-report.json", "JSON files (*.json)",
        )
        if not filename:
            return
        if not filename.lower().endswith(".json"):
            filename += ".json"
        self.controller.export_result(filename)

    def _export_finished(self, success: bool, code: str) -> None:
        if success:
            self.statusBar().showMessage("JSON report exported successfully. No upload or automatic history was created.")
        else:
            self.statusBar().showMessage("Export failed safely (controlled code: " + code + "). No partial file was committed.")
        self._state_updated()

    def _budget_changed(self, value: int) -> None:
        self.views["diagnostics"].time_budget.setValue(value)
        self.settings.setValue("diagnostics/time_budget", value)

    def _sidebar_changed(self, collapsed: bool) -> None:
        self.sidebar.set_collapsed(collapsed)
        self.settings.setValue("ui/compact_sidebar", collapsed)

    def _decoration_changed(self, visible: bool) -> None:
        self.views["home"].hero.globe.setVisible(visible)
        self.settings.setValue("ui/decorative_globe", visible)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.edge_glow.setGeometry(0, 0, event.size().width(), event.size().height())

    def closeEvent(self, event) -> None:
        if self._close_allowed:
            event.accept()
            return
        event.ignore()
        if not self._closing:
            if self.state.active or self.controller.exporting:
                answer = QMessageBox.question(
                    self,
                    "Finish background work before closing",
                    "Diagnostic cancellation is cooperative and an export must finish its atomic file write. "
                    "Close automatically when all background work has stopped?",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                if answer != QMessageBox.Yes:
                    return
            self._closing = True
            self.sidebar.setEnabled(False)
            self.stack.setEnabled(False)
            self.backend_badge.set_status("Backend: Closing safely")
            self.statusBar().showMessage("Waiting for background work to finish; no thread will be forcibly terminated.")
            QTimer.singleShot(0, self.controller.request_close)

    def _finish_close(self) -> None:
        self._close_allowed = True
        self.close()
