"""Full-diagnostic options and the shared collection-result overview."""

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton

from network_diagnostic.diagnostic_service import (
    ADDRESS_LOOKUP_HOSTNAMES, DEFAULT_DNS_HOSTNAME, DEFAULT_PING_TARGETS,
)
from network_diagnostic.gui.presentation import collection_results, duration_text, enum_text, safe_join
from network_diagnostic.gui.table_model import RowsTableModel
from network_diagnostic.gui.widgets import Card, DataTable, KeyValueList, ProgressIndicator, StatusBadge, ViewPage

LOCAL_OBSERVATION_FLAGS = (
    "include_routing", "include_interfaces", "include_listening_sockets", "include_system_info",
    "include_local_addresses", "include_dns_configuration", "include_interface_statistics",
)


def comprehensive_options(time_budget: int) -> dict:
    """Return one explicit full request for the existing snapshot collector."""
    options = {
        "time_budget": time_budget,
        "ping_targets": DEFAULT_PING_TARGETS,
        "dns_hostname": DEFAULT_DNS_HOSTNAME,
        "address_hostnames": ADDRESS_LOOKUP_HOSTNAMES,
        "include_dns_query": True,
        "include_dns_latency": True,
    }
    for name in LOCAL_OBSERVATION_FLAGS:
        options[name] = True
    return options


def local_diagnostic_options(time_budget: int) -> dict:
    """Return full local observation without external ICMP or DNS probes."""
    options = comprehensive_options(time_budget)
    options["ping_targets"] = ()
    options["address_hostnames"] = ()
    options["include_dns_query"] = False
    options["include_dns_latency"] = False
    return options


class DiagnosticsView(ViewPage):
    """Read-only overview of the full diagnostic started from Home."""

    cancel_requested = Signal()

    def __init__(self, state, parent=None) -> None:
        super().__init__(
            "Diagnostics",
            "Collection status and result availability. Start the full diagnostic from Home; "
            "use Network Tools for individual ping or DNS operations.",
            parent,
        )
        self.state = state
        action_card = Card("Current Diagnostic Run")
        explanation = QLabel(
            "The full request collects local system, interface, address, route and socket observations, "
            "plus the configured ICMP and DNS measurements. Cancellation is cooperative."
        )
        explanation.setWordWrap(True)
        explanation.setObjectName("SecondaryText")
        action_card.layout.addWidget(explanation)
        self.status_badge = StatusBadge()
        action_card.layout.addWidget(self.status_badge)
        self.progress = ProgressIndicator()
        action_card.layout.addWidget(self.progress)
        self.cancel_button = QPushButton("Cancel active run")
        self.cancel_button.setObjectName("DangerButton")
        row = QHBoxLayout()
        row.addWidget(self.cancel_button)
        row.addStretch()
        action_card.layout.addLayout(row)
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

    def refresh(self) -> None:
        status = self.state.run_state.value.replace("_", " ").title() + " — " + self.state.phase
        self.status_badge.set_status(status)
        self.progress.set_running(self.state.active, self.state.phase)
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
