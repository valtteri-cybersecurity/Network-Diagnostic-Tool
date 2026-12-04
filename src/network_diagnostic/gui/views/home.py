"""Home overview bound exclusively to the current application state."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QPushButton

from network_diagnostic.diagnostic_analysis.models import CorrelationDecision, Severity
from network_diagnostic.gui.presentation import (
    NOT_RUN, collection_summary, duration_text, safe_join, timestamp_text,
)
from network_diagnostic.gui.state import RunState
from network_diagnostic.gui.widgets import (
    Card, HeroBanner, KeyValueList, MetricCard, ProgressIndicator, StatusBadge, ViewPage,
)


class HomeView(ViewPage):
    run_requested = Signal()
    cancel_requested = Signal()
    navigate_requested = Signal(str)

    def __init__(self, state, parent=None) -> None:
        super().__init__("Home", "Overview · Diagnostics · Analysis · Evidence-based reporting", parent)
        self.state = state
        self.layout.removeWidget(self.title)
        self.layout.removeWidget(self.description)
        self.title.deleteLater()
        self.description.deleteLater()
        self.hero = HeroBanner()
        self.layout.addWidget(self.hero)
        grid = QGridLayout()
        grid.setSpacing(14)
        self.layout.addLayout(grid)

        self.status_card = Card("Diagnostic Status")
        title_row = QHBoxLayout()
        self.status_badge = StatusBadge()
        title_row.addStretch()
        title_row.addWidget(self.status_badge)
        self.status_card.layout.insertLayout(1, title_row)
        self.progress = ProgressIndicator()
        self.status_card.layout.addWidget(self.progress)
        self.status_values = KeyValueList(("Collection", "Analysis", "Findings", "Correlations", "Snapshot"))
        self.status_card.layout.addWidget(self.status_values)
        grid.addWidget(self.status_card, 0, 0)

        self.quick_card = Card("Full Diagnostic")
        self.run_button = QPushButton("▶  Run full diagnostic")
        self.cancel_button = QPushButton("Cancel active run")
        self.analysis_button = QPushButton("View prioritized findings")
        self.report_button = QPushButton("Open current report")
        quick_grid = QGridLayout()
        quick_grid.addWidget(self.run_button, 0, 0, 1, 3)
        quick_grid.addWidget(self.cancel_button, 1, 0)
        quick_grid.addWidget(self.analysis_button, 1, 1)
        quick_grid.addWidget(self.report_button, 1, 2)
        self.quick_card.layout.addLayout(quick_grid)
        self.run_button.setObjectName("PrimaryButton")
        self.cancel_button.setObjectName("DangerButton")
        self.run_button.setToolTip("Collect all supported local observations and the configured ICMP/DNS measurements")
        self.cancel_button.setToolTip("Request cooperative cancellation of the active full diagnostic")
        self.analysis_button.setToolTip("Inspect findings in severity order with expandable technical details")
        self.report_button.setToolTip("Preview and export the current structured diagnostic report")
        grid.addWidget(self.quick_card, 0, 1)

        self.latest_card = Card("Latest Diagnostic Summary")
        self.latest_status = QLabel(NOT_RUN)
        self.latest_status.setObjectName("SectionTitle")
        self.latest_card.layout.addWidget(self.latest_status)
        self.latest_values = KeyValueList(
            ("Finished", "Collection results", "Snapshot schema", "Ruleset version", "Rule evaluations", "Duration")
        )
        self.latest_card.layout.addWidget(self.latest_values)
        grid.addWidget(self.latest_card, 1, 0)

        self.findings_card = Card("Diagnostic Findings")
        severity_grid = QGridLayout()
        self.severity_metrics = {}
        for index, severity in enumerate((Severity.CRITICAL, Severity.ERROR, Severity.WARNING, Severity.INFO)):
            metric = MetricCard(severity.value.replace("_", " ").title(), "—")
            metric.setAccessibleName(severity.value + " finding count")
            self.severity_metrics[severity] = metric
            severity_grid.addWidget(metric, 0, index)
        self.findings_card.layout.addLayout(severity_grid)
        self.correlation_label = QLabel("Correlations: —")
        self.findings_card.layout.addWidget(self.correlation_label)
        self.findings_note = QLabel("Evidence-based analysis only. No automatic fixes or health score.")
        self.findings_note.setObjectName("SecondaryText")
        self.findings_note.setWordWrap(True)
        self.findings_card.layout.addWidget(self.findings_note)
        grid.addWidget(self.findings_card, 1, 1)

        self.system_card = Card("System Overview")
        system_grid = QGridLayout()
        self.system_metrics = {}
        for index, key in enumerate(("OS", "Distribution", "Architecture", "Kernel")):
            metric = MetricCard(key)
            self.system_metrics[key] = metric
            system_grid.addWidget(metric, 0, index)
        self.system_card.layout.addLayout(system_grid)
        grid.addWidget(self.system_card, 2, 0)

        self.network_card = Card("Network Overview")
        network_grid = QGridLayout()
        self.network_metrics = {}
        for index, key in enumerate(("Host", "Interfaces", "Gateway", "DNS Servers")):
            metric = MetricCard(key)
            self.network_metrics[key] = metric
            network_grid.addWidget(metric, 0, index)
        for index, key in enumerate(("Local addresses", "Link records", "Listening sockets", "DNS answers")):
            metric = MetricCard(key)
            self.network_metrics[key] = metric
            network_grid.addWidget(metric, 1, index)
        self.network_card.layout.addLayout(network_grid)
        grid.addWidget(self.network_card, 2, 1)

        note = QLabel(
            "Note: Analysis is based on collected evidence. An empty findings list does not guarantee a healthy network. "
            "Correlation alone does not prove a root cause."
        )
        note.setWordWrap(True)
        note.setObjectName("SecondaryText")
        self.layout.addWidget(note)
        self.layout.addStretch(1)

        self.run_button.clicked.connect(self.run_requested.emit)
        self.cancel_button.clicked.connect(self.cancel_requested.emit)
        self.analysis_button.clicked.connect(self._open_analysis)
        self.report_button.clicked.connect(self._open_report)
        self.refresh()

    def _open_analysis(self) -> None:
        self.navigate_requested.emit("analysis")

    def _open_report(self) -> None:
        self.navigate_requested.emit("reports")

    def refresh(self) -> None:
        state = self.state.run_state
        snapshot = self.state.snapshot
        report = self.state.report
        status_text = state.value.replace("_", " ").title()
        if state is RunState.RUNNING:
            status_text = "Running — " + self.state.phase
        self.status_badge.set_status(status_text)
        self.progress.set_running(state is RunState.RUNNING, self.state.phase)
        self.run_button.setEnabled(not self.state.active and not self.state.closing and not self.state.exporting)
        self.cancel_button.setEnabled(self.state.active)
        if snapshot is None:
            self.status_values.set_value("Collection", "Not started")
            self.status_values.set_value("Analysis", "Not started")
            self.status_values.set_value("Findings", "—")
            self.status_values.set_value("Correlations", "—")
            self.status_values.set_value("Snapshot", "—")
            self.latest_status.setText(status_text)
            if state is RunState.IDLE:
                self.latest_status.setText(NOT_RUN)
            for key in self.latest_values.values:
                self.latest_values.set_value(key, "—")
            for metric in self.severity_metrics.values():
                metric.set_value("—")
            self.correlation_label.setText("Correlations: —")
            for metric in self.system_metrics.values():
                metric.set_value("—")
            for metric in self.network_metrics.values():
                metric.set_value("—")
            return
        analysis_text = "Not available"
        finding_count = "—"
        correlation_count = "—"
        ruleset_version = "—"
        evaluation_count = "—"
        formed = 0
        if report is not None:
            analysis_text = "Available"
            finding_count = len(report.findings)
            correlation_count = 0
            ruleset_version = report.ruleset_version
            evaluation_count = len(report.evaluations)
            for evaluation in report.correlation_evaluations:
                if evaluation.decision is CorrelationDecision.FORMED:
                    formed += 1
            correlation_count = formed
        self.status_values.set_value("Collection", collection_summary(snapshot))
        self.status_values.set_value("Analysis", analysis_text)
        self.status_values.set_value("Findings", finding_count)
        self.status_values.set_value("Correlations", correlation_count)
        self.status_values.set_value("Snapshot", snapshot.snapshot_id)
        self.latest_status.setText(status_text)
        self.latest_values.set_value("Finished", timestamp_text(snapshot.finished_at))
        self.latest_values.set_value("Collection results", collection_summary(snapshot))
        self.latest_values.set_value("Snapshot schema", snapshot.schema_version)
        self.latest_values.set_value("Ruleset version", ruleset_version)
        self.latest_values.set_value("Rule evaluations", evaluation_count)
        self.latest_values.set_value("Duration", duration_text(snapshot.duration_seconds))
        for severity, metric in self.severity_metrics.items():
            count = 0
            if report is not None:
                for finding in report.findings:
                    if finding.severity is severity:
                        count += 1
                metric.set_value(count)
            else:
                metric.set_value("—")
        correlation_total = 0
        if report is not None:
            correlation_total = len(report.correlation_evaluations)
        self.correlation_label.setText(f"Formed correlations: {formed} · Total candidate evaluations: {correlation_total}")
        info = snapshot.system_info
        system_values = ("Not collected", "Not collected", "Not collected", "Not collected")
        if info is not None:
            system_values = (info.operating_system, info.distribution_name, info.architecture, info.kernel_release)
        for key, value in zip(("OS", "Distribution", "Architecture", "Kernel"), system_values):
            self.system_metrics[key].set_value(value)
        routing = snapshot.routing.value
        host = None
        gateway = None
        if routing is not None:
            host = routing.hostname
            gateway = routing.gateway
        interfaces = snapshot.interfaces.value
        interface_detail = ""
        interface_count = "Not available"
        if interfaces is not None:
            connected = 0
            for interface in interfaces:
                if interface.state is not None and "connected" in interface.state.lower():
                    if "disconnected" not in interface.state.lower():
                        connected += 1
            interface_detail = f"{connected} reported connected"
            interface_count = len(interfaces)
        host_value = "Not available"
        gateway_value = "Not available"
        if host is not None:
            host_value = host
        if gateway is not None:
            gateway_value = gateway
        self.network_metrics["Host"].set_value(host_value)
        self.network_metrics["Interfaces"].set_value(interface_count, interface_detail)
        self.network_metrics["Gateway"].set_value(gateway_value)
        configuration = None
        if snapshot.dns_configuration is not None:
            configuration = snapshot.dns_configuration.value
        nameserver_value = "Not collected"
        if configuration is not None and configuration.nameservers is not None:
            nameserver_value = safe_join(configuration.nameservers)
        self.network_metrics["DNS Servers"].set_value(nameserver_value)
        address_count = "Not collected"
        address_detail = "Address inventory was not requested or is unavailable"
        if snapshot.local_addresses is not None and snapshot.local_addresses.value is not None:
            address_count = 0
            address_interfaces = len(snapshot.local_addresses.value.interfaces)
            for interface in snapshot.local_addresses.value.interfaces:
                address_count += len(interface.addresses)
            address_detail = f"{address_interfaces} interfaces in the address inventory"
        self.network_metrics["Local addresses"].set_value(address_count, address_detail)
        link_count = "Not available"
        if snapshot.interface_statistics is not None and snapshot.interface_statistics.value is not None:
            link_count = len(snapshot.interface_statistics.value.interfaces)
        self.network_metrics["Link records"].set_value(link_count, "Kernel link state and cumulative counters")
        socket_count = "Not available"
        if snapshot.listening_sockets.value is not None:
            socket_count = len(snapshot.listening_sockets.value)
        self.network_metrics["Listening sockets"].set_value(socket_count, "Observed listeners; not a vulnerability count")
        dns_answers = 0
        for result in snapshot.dns_addresses:
            if result.value is not None:
                dns_answers += len(result.value.ipv4_addresses) + len(result.value.ipv6_addresses)
        self.network_metrics["DNS answers"].set_value(dns_answers, f"{len(snapshot.dns_addresses)} completed or attempted host lookups")
