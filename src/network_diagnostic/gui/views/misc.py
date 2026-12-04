"""Non-sensitive GUI settings and transparent application information."""

from importlib.metadata import PackageNotFoundError, version

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QCheckBox, QGridLayout, QLabel, QSpinBox

from network_diagnostic.diagnostic_service import ANALYSIS_RULESET_VERSION
from network_diagnostic.gui.widgets import Card, KeyValueList, SafeTextBrowser, ViewPage


class SettingsView(ViewPage):
    budget_changed = Signal(int)
    sidebar_changed = Signal(bool)
    decoration_changed = Signal(bool)

    def __init__(self, state, parent=None) -> None:
        super().__init__("Settings", "Only non-sensitive interface preferences and bounded diagnostic defaults are stored.", parent)
        self.state = state
        self.interface_card = Card("Interface Preferences")
        self.compact_sidebar = QCheckBox("Use compact navigation sidebar")
        self.decorative_globe = QCheckBox("Show decorative network globe on Home")
        self.decorative_globe.setChecked(True)
        self.interface_card.layout.addWidget(self.compact_sidebar)
        self.interface_card.layout.addWidget(self.decorative_globe)
        self.layout.addWidget(self.interface_card)
        self.diagnostic_card = Card("Diagnostic Defaults")
        grid = QGridLayout()
        self.time_budget = QSpinBox()
        self.time_budget.setRange(1, 600)
        self.time_budget.setValue(30)
        self.time_budget.setSuffix(" s")
        self.time_budget.setToolTip("Applied to the full diagnostic started from Home; backend enforces the same range")
        grid.addWidget(QLabel("Default shared time budget"), 0, 0)
        grid.addWidget(self.time_budget, 0, 1)
        self.diagnostic_card.layout.addLayout(grid)
        privacy = QLabel(
            "QSettings stores only compact-sidebar, decorative-globe and time-budget preferences. Diagnostic targets, "
            "addresses, hostnames, snapshots, findings and report contents are never stored in QSettings."
        )
        privacy.setWordWrap(True)
        privacy.setObjectName("SecondaryText")
        self.diagnostic_card.layout.addWidget(privacy)
        self.layout.addWidget(self.diagnostic_card)
        self.layout.addStretch(1)
        self.time_budget.valueChanged.connect(self.budget_changed.emit)
        self.compact_sidebar.toggled.connect(self.sidebar_changed.emit)
        self.decorative_globe.toggled.connect(self.decoration_changed.emit)


class AboutView(ViewPage):
    def __init__(self, state, parent=None) -> None:
        super().__init__("About Netrivux", "Network Diagnostics & Analysis — a read-only Linux desktop interface.", parent)
        self.state = state
        self.identity_card = Card("Software & Ruleset")
        self.identity = KeyValueList(("Application brand", "Python package", "Software version", "Analysis ruleset", "Snapshot capture / export", "Platform"))
        self.identity.set_value("Application brand", "Netrivux")
        self.identity.set_value("Python package", "network-diagnostic")
        self.identity.set_value("Software version", software_version())
        self.identity.set_value("Analysis ruleset", ANALYSIS_RULESET_VERSION)
        self.identity.set_value("Snapshot capture / export", "Schema 1 / schema 2 JSON")
        self.identity.set_value("Platform", "Linux · Python 3.11+ · Qt Widgets (PySide6)")
        self.identity_card.layout.addWidget(self.identity)
        self.layout.addWidget(self.identity_card)
        self.license_card = Card("License & Scope Information")
        text = SafeTextBrowser()
        text.setPlainText(
            "Project license: no license file or package license declaration is present in this build. "
            "Refer to the upstream project for authoritative licensing terms.\n\n"
            "PySide6 and Qt are separate installed dependencies. Their license notices are shipped with those "
            "distributions; the Netrivux wheel does not bundle Qt libraries.\n\n"
            "Netrivux performs read-only diagnostics through the existing Network-Diagnostic-Tool backend. "
            "It does not require root privileges, repair configurations, block attacks, detect malware, "
            "provide continuous protection or guarantee network health. All exports require an explicit user action."
        )
        self.license_card.layout.addWidget(text)
        self.layout.addWidget(self.license_card)
        self.layout.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        report = self.state.report
        if report is not None:
            self.identity.set_value("Analysis ruleset", report.ruleset_version)


def software_version() -> str:
    try:
        return version("network-diagnostic")
    except PackageNotFoundError:
        return "Unknown (package metadata unavailable)"
