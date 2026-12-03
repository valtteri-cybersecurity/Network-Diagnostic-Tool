"""Diagnostic request controls and structured collection-result overview."""

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QCheckBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QSpinBox

from network_diagnostic.diagnostic_service import (
    ADDRESS_LOOKUP_HOSTNAMES, DEFAULT_DNS_HOSTNAME, DEFAULT_PING_TARGETS,
)
from network_diagnostic.gui.presentation import collection_results, duration_text, enum_text, safe_join
from network_diagnostic.gui.table_model import RowsTableModel
from network_diagnostic.gui.widgets import Card, DataTable, KeyValueList, ProgressIndicator, StatusBadge, ViewPage


class DiagnosticsView(ViewPage):
    run_requested = Signal(dict)
    cancel_requested = Signal()

    def __init__(self, state, parent=None) -> None:
        super().__init__(
            "Diagnostics",
            "Select read-only observations. External ICMP/DNS traffic occurs only after you start a run.",
            parent,
        )
        self.state = state
        self.request_card = Card("Diagnostic Targets & Collection Options")
        form = QGridLayout()
        self.ping_checks = {}
        ping_row = QHBoxLayout()
        for target in DEFAULT_PING_TARGETS:
            check = QCheckBox(target)
            check.setChecked(True)
            check.setToolTip("Predefined backend ping target: " + target)
            self.ping_checks[target] = check
            ping_row.addWidget(check)
        ping_row.addStretch()
        form.addWidget(QLabel("Ping targets"), 0, 0)
        form.addLayout(ping_row, 0, 1)
        self.dns_hostname = QLineEdit(DEFAULT_DNS_HOSTNAME)
        self.dns_hostname.setMaxLength(254)
        self.dns_hostname.setAccessibleName("DNS query hostname")
        form.addWidget(QLabel("DNS query hostname"), 1, 0)
        form.addWidget(self.dns_hostname, 1, 1)
        self.address_hostnames = QLineEdit(", ".join(ADDRESS_LOOKUP_HOSTNAMES))
        self.address_hostnames.setMaxLength(1100)
        self.address_hostnames.setAccessibleName("Address lookup hostnames, comma separated, at most four")
        form.addWidget(QLabel("Address lookups (max. 4)"), 2, 0)
        form.addWidget(self.address_hostnames, 2, 1)
        self.time_budget = QSpinBox()
        self.time_budget.setRange(1, 600)
        self.time_budget.setValue(30)
        self.time_budget.setSuffix(" s")
        self.time_budget.setAccessibleName("Shared diagnostic time budget in seconds")
        form.addWidget(QLabel("Shared time budget"), 3, 0)
        form.addWidget(self.time_budget, 3, 1)
        self.request_card.layout.addLayout(form)

        options_grid = QGridLayout()
        self.flags = {}
        flag_definitions = (
            ("include_routing", "IPv4 routing", 0, 0, True),
            ("include_interfaces", "NetworkManager interfaces", 0, 1, True),
            ("include_listening_sockets", "Listening sockets", 0, 2, True),
            ("include_dns_query", "System DNS query", 1, 0, True),
            ("include_dns_latency", "Direct DNS latency", 1, 1, True),
            ("include_system_info", "Local system information", 1, 2, True),
            ("include_local_addresses", "Local IP addresses", 2, 0, True),
            ("include_dns_configuration", "Local DNS configuration", 2, 1, True),
            ("include_interface_statistics", "Interface link state & counters", 2, 2, True),
        )
        for name, label, row, column, checked in flag_definitions:
            check = QCheckBox(label)
            check.setChecked(checked)
            self.flags[name] = check
            options_grid.addWidget(check, row, column)
        self.request_card.layout.addLayout(options_grid)
        self.privacy_note = QLabel(
            "Validation is performed by the backend before any command runs. Empty ping/address target lists and "
            "disabled DNS options avoid those external probes. Results remain in memory until you explicitly export them."
        )
        self.privacy_note.setWordWrap(True)
        self.privacy_note.setObjectName("SecondaryText")
        self.request_card.layout.addWidget(self.privacy_note)
        self.layout.addWidget(self.request_card)

        action_card = Card("Run Control")
        self.run_button = QPushButton("Run selected diagnostics")
        self.run_button.setObjectName("PrimaryButton")
        self.local_preset_button = QPushButton("Use local-only preset")
        self.cancel_button = QPushButton("Cancel active run")
        self.cancel_button.setObjectName("DangerButton")
        row = QHBoxLayout()
        row.addWidget(self.run_button)
        row.addWidget(self.local_preset_button)
        row.addWidget(self.cancel_button)
        row.addStretch()
        action_card.layout.addLayout(row)
        self.status_badge = StatusBadge()
        action_card.layout.addWidget(self.status_badge, 0)
        self.progress = ProgressIndicator()
        action_card.layout.addWidget(self.progress)
        self.run_button.clicked.connect(self._request_run)
        self.local_preset_button.clicked.connect(self.use_local_only_preset)
        self.cancel_button.clicked.connect(self.cancel_requested.emit)
        self.layout.addWidget(action_card)

        self.results_card = Card("Collection Results")
        self.result_summary = KeyValueList(("Run state", "Snapshot", "Time budget"))
        self.results_card.layout.addWidget(self.result_summary)
        self.table = DataTable()
        self.model = RowsTableModel(("Operation", "Target", "Status", "Issue codes", "Duration"))
        self.table.setModel(self.model)
        self.table.setColumnWidth(0, 190)
        self.table.setColumnWidth(1, 210)
        self.table.setColumnWidth(2, 120)
        self.results_card.layout.addWidget(self.table)
        self.layout.addWidget(self.results_card)
        self.layout.addStretch(1)
        self.refresh()

    def options(self) -> dict:
        ping_targets = []
        for target in DEFAULT_PING_TARGETS:
            if self.ping_checks[target].isChecked():
                ping_targets.append(target)
        address_hostnames = []
        for value in self.address_hostnames.text().split(","):
            hostname = value.strip()
            if hostname:
                address_hostnames.append(hostname)
        result = {
            "time_budget": self.time_budget.value(),
            "ping_targets": tuple(ping_targets),
            "address_hostnames": tuple(address_hostnames),
            "dns_hostname": self.dns_hostname.text().strip(),
        }
        for name, check in self.flags.items():
            result[name] = check.isChecked()
        return result

    def _request_run(self) -> None:
        self.run_requested.emit(self.options())

    def use_local_only_preset(self) -> None:
        for check in self.ping_checks.values():
            check.setChecked(False)
        self.address_hostnames.clear()
        self.flags["include_dns_query"].setChecked(False)
        self.flags["include_dns_latency"].setChecked(False)
        for name in (
            "include_routing", "include_interfaces", "include_listening_sockets", "include_system_info",
            "include_local_addresses", "include_dns_configuration", "include_interface_statistics",
        ):
            self.flags[name].setChecked(True)

    def refresh(self) -> None:
        self.status_badge.set_status(self.state.run_state.value.replace("_", " ").title() + " — " + self.state.phase)
        self.progress.set_running(self.state.active, self.state.phase)
        self.run_button.setEnabled(not self.state.active and not self.state.closing)
        self.local_preset_button.setEnabled(not self.state.active and not self.state.closing)
        self.cancel_button.setEnabled(self.state.active)
        snapshot = self.state.snapshot
        snapshot_id = "—"
        time_budget = "—"
        if snapshot is not None:
            snapshot_id = snapshot.snapshot_id
            time_budget = snapshot.time_budget_seconds
        self.result_summary.set_value("Run state", self.state.run_state.value)
        self.result_summary.set_value("Snapshot", snapshot_id)
        self.result_summary.set_value("Time budget", time_budget)
        rows = []
        for result in collection_results(snapshot):
            issue_codes = []
            for issue in result.issues:
                code = issue.code
                if issue.field is not None:
                    code += ":" + issue.field
                issue_codes.append(code)
            rows.append((result.operation_id, result.target, enum_text(result.status), safe_join(issue_codes), duration_text(result.duration_seconds)))
        self.model.set_rows(rows)
