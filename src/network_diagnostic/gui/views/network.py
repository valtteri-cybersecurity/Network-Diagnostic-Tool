"""Network tools and structured interfaces, routing, DNS and security views."""

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QTabWidget

from network_diagnostic.diagnostic_service import ADDRESS_LOOKUP_HOSTNAMES, DEFAULT_DNS_HOSTNAME, DEFAULT_PING_TARGETS
from network_diagnostic.gui.presentation import duration_text, enum_text, fallback, issue_codes, safe_join
from network_diagnostic.gui.views.diagnostics import LOCAL_OBSERVATION_FLAGS
from network_diagnostic.gui.table_model import RowsTableModel
from network_diagnostic.gui.widgets import Card, DataTable, KeyValueList, SafeTextBrowser, StatusBadge, ViewPage


def no_collection_options() -> dict:
    return {
        "time_budget": 30,
        "ping_targets": (),
        "address_hostnames": (),
        "dns_hostname": DEFAULT_DNS_HOSTNAME,
        "include_routing": False,
        "include_interfaces": False,
        "include_listening_sockets": False,
        "include_dns_query": False,
        "include_dns_latency": False,
        "include_system_info": False,
        "include_local_addresses": False,
        "include_dns_configuration": False,
        "include_interface_statistics": False,
    }


class NetworkToolsView(ViewPage):
    run_requested = Signal(dict)
    cancel_requested = Signal()

    def __init__(self, state, parent=None) -> None:
        super().__init__(
            "Network Tools",
            "Run one publicly supported backend operation into the shared snapshot. Every run requires your action.",
            parent,
        )
        self.state = state
        request = Card("Diagnostic Tool")
        grid = QGridLayout()
        self.operation = QComboBox()
        self.operation.addItem("Ping (predefined target)", "ping")
        self.operation.addItem("System DNS query", "dns_query")
        self.operation.addItem("Direct DNS latency", "dns_latency")
        self.operation.addItem("IPv4 / IPv6 address lookup", "addresses")
        self.operation.addItem("Local inventory (no external probes)", "local")
        self.operation.setAccessibleName("Network diagnostic operation")
        self.ping_target = QComboBox()
        for target in DEFAULT_PING_TARGETS:
            self.ping_target.addItem(target, target)
        self.ping_target.setAccessibleName("Predefined ping target")
        self.dns_hostname = QLineEdit(DEFAULT_DNS_HOSTNAME)
        self.dns_hostname.setMaxLength(254)
        self.dns_hostname.setAccessibleName("Single DNS query hostname")
        self.hostnames = QLineEdit(", ".join(ADDRESS_LOOKUP_HOSTNAMES))
        self.hostnames.setMaxLength(1100)
        self.hostnames.setAccessibleName("Comma-separated address lookup hostnames, at most four")
        grid.addWidget(QLabel("Operation"), 0, 0)
        grid.addWidget(self.operation, 0, 1)
        grid.addWidget(QLabel("Ping target"), 1, 0)
        grid.addWidget(self.ping_target, 1, 1)
        grid.addWidget(QLabel("DNS query hostname"), 2, 0)
        grid.addWidget(self.dns_hostname, 2, 1)
        grid.addWidget(QLabel("Address lookups (max. 4)"), 3, 0)
        grid.addWidget(self.hostnames, 3, 1)
        request.layout.addLayout(grid)
        self.run_button = QPushButton("Run selected tool")
        self.run_button.setObjectName("PrimaryButton")
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setObjectName("DangerButton")
        row = QHBoxLayout()
        row.addWidget(self.run_button)
        row.addWidget(self.cancel_button)
        row.addStretch()
        request.layout.addLayout(row)
        self.status = StatusBadge()
        request.layout.addWidget(self.status)
        note = QLabel(
            "Ping targets are restricted to backend-approved names. DNS hostnames are passed unchanged to backend validation. "
            "The local inventory disables ping and external DNS requests."
        )
        note.setWordWrap(True)
        note.setObjectName("SecondaryText")
        request.layout.addWidget(note)
        self.layout.addWidget(request)
        self.results_card = Card("Current Snapshot Tool Results")
        self.table = DataTable()
        self.model = RowsTableModel(("Operation", "Target", "Status", "Details"))
        self.table.setModel(self.model)
        self.results_card.layout.addWidget(self.table)
        self.layout.addWidget(self.results_card)
        self.layout.addStretch(1)
        self.run_button.clicked.connect(self._run)
        self.cancel_button.clicked.connect(self.cancel_requested.emit)
        self.refresh()

    def _run(self) -> None:
        options = no_collection_options()
        operation = self.operation.currentData()
        if operation == "ping":
            options["ping_targets"] = (self.ping_target.currentData(),)
        elif operation == "dns_query":
            options["include_dns_query"] = True
            options["dns_hostname"] = self.dns_hostname.text().strip()
        elif operation == "dns_latency":
            options["include_dns_latency"] = True
            options["dns_hostname"] = self.dns_hostname.text().strip()
        elif operation == "addresses":
            targets = []
            for value in self.hostnames.text().split(","):
                target = value.strip()
                if target:
                    targets.append(target)
            options["address_hostnames"] = tuple(targets)
        else:
            for name in LOCAL_OBSERVATION_FLAGS:
                options[name] = True
        self.run_requested.emit(options)

    def refresh(self) -> None:
        self.status.set_status(self.state.run_state.value.replace("_", " ").title() + " — " + self.state.phase)
        self.run_button.setEnabled(not self.state.active and not self.state.closing and not self.state.exporting)
        self.cancel_button.setEnabled(self.state.active)
        snapshot = self.state.snapshot
        rows = []
        if snapshot is not None:
            for result in snapshot.pings:
                value = result.value
                details = safe_join(issue_codes(result))
                if value is not None:
                    details = (
                        f"sent={value.packets_sent}, received={value.packets_received}, loss={value.packet_loss_percent}%, "
                        f"avg RTT={value.avg_rtt_ms} ms, reachable={value.reachable}, error={value.error_code or value.error}"
                    )
                rows.append((result.operation_id, result.target, enum_text(result.status), details))
            for result in (snapshot.dns_query, snapshot.dns_latency):
                value = result.value
                details = safe_join(issue_codes(result))
                if value is not None:
                    if result.operation_id == "dns.query":
                        details = f"resolved={value.resolved}, address={value.ip_address}, execution={enum_text(value.execution_status)}, error={value.error_code or value.error}"
                    else:
                        details = (
                            f"DNS status={value.dns_status}, answers={value.answer_count}, latency={value.dns_latency_ms} ms, "
                            f"execution={enum_text(value.execution_status)}, error={value.error_code or value.error}"
                        )
                rows.append((result.operation_id, result.target, enum_text(result.status), details))
            for result in snapshot.dns_addresses:
                value = result.value
                details = safe_join(issue_codes(result))
                if value is not None:
                    details = "IPv4=" + safe_join(value.ipv4_addresses) + "; IPv6=" + safe_join(value.ipv6_addresses)
                    if value.ipv4 is not None:
                        details += "; IPv4 status=" + enum_text(value.ipv4.execution_status)
                    if value.ipv6 is not None:
                        details += "; IPv6 status=" + enum_text(value.ipv6.execution_status)
                rows.append((result.operation_id, result.target, enum_text(result.status), details))
        self.model.set_rows(rows)


class InterfacesView(ViewPage):
    def __init__(self, state, parent=None) -> None:
        super().__init__("Interfaces", "NetworkManager state, local addresses, link flags and cumulative counters.", parent)
        self.state = state
        self.summary = KeyValueList(("NetworkManager interfaces", "Address inventory", "Link inventory"))
        self.layout.addWidget(self.summary)
        self.tabs = QTabWidget()
        self.layout.addWidget(self.tabs)
        self.interface_table = DataTable()
        self.interface_model = RowsTableModel(("Device", "Type", "NetworkManager state", "Connection"))
        self.interface_table.setModel(self.interface_model)
        self.tabs.addTab(self.interface_table, "NetworkManager")
        self.address_table = DataTable()
        self.address_model = RowsTableModel(("Interface", "Index", "Family", "Address / prefix", "Scope", "Flags"))
        self.address_table.setModel(self.address_model)
        self.tabs.addTab(self.address_table, "Addresses")
        self.statistics_table = DataTable()
        self.statistics_model = RowsTableModel(
            ("Interface", "MTU", "Operational", "Admin UP", "LOWER_UP", "RX counters", "TX counters", "Source")
        )
        self.statistics_table.setModel(self.statistics_model)
        self.tabs.addTab(self.statistics_table, "Link & counters")
        note = QLabel(
            "Administrative, operational and NetworkManager states are separate observations. RX/TX values are cumulative "
            "since reset; one snapshot does not establish a current traffic, error or drop rate."
        )
        note.setWordWrap(True)
        note.setObjectName("SecondaryText")
        self.layout.addWidget(note)
        self.layout.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        snapshot = self.state.snapshot
        interfaces = None
        addresses = None
        statistics = None
        if snapshot is not None:
            interfaces = snapshot.interfaces.value
            if snapshot.local_addresses is not None:
                addresses = snapshot.local_addresses.value
            if snapshot.interface_statistics is not None:
                statistics = snapshot.interface_statistics.value
        interface_count = "Not available"
        address_count = "Not available"
        statistics_count = "Not available"
        if interfaces is not None:
            interface_count = len(interfaces)
        if addresses is not None:
            address_count = len(addresses.interfaces)
        if statistics is not None:
            statistics_count = len(statistics.interfaces)
        self.summary.set_value("NetworkManager interfaces", interface_count)
        self.summary.set_value("Address inventory", address_count)
        self.summary.set_value("Link inventory", statistics_count)
        interface_rows = []
        if interfaces is not None:
            for item in interfaces:
                interface_rows.append((item.device, item.interface_type, item.state, item.connection))
        self.interface_model.set_rows(interface_rows)
        address_rows = []
        if addresses is not None:
            for interface in addresses.interfaces:
                if not interface.addresses:
                    address_rows.append((interface.interface_name, interface.interface_index, "—", "No addresses observed", "—", "—"))
                for address in interface.addresses:
                    value = f"{address.address}/{address.prefix_length}"
                    address_rows.append((interface.interface_name, interface.interface_index, f"IPv{address.family}", value, address.scope, safe_join(address.flags)))
        self.address_model.set_rows(address_rows)
        statistic_rows = []
        if statistics is not None:
            for item in statistics.interfaces:
                rx = counter_text(item.rx)
                tx = counter_text(item.tx)
                statistic_rows.append((item.interface_name, item.mtu, item.operational_state, item.administrative_up, item.lower_up, rx, tx, item.statistics_source))
        self.statistics_model.set_rows(statistic_rows)


def counter_text(counter) -> str:
    if counter is None:
        return "Not reported"
    return f"bytes={counter.bytes}, packets={counter.packets}, errors={counter.errors}, dropped={counter.dropped}"


class RoutingView(ViewPage):
    def __init__(self, state, parent=None) -> None:
        super().__init__("Routing", "Captured IPv4 main-table routes, default gateway data and explicit scope limitations.", parent)
        self.state = state
        self.summary_card = Card("Default Route & Host Observations")
        self.summary = KeyValueList(("Hostname", "Interface", "IPv4 address", "Gateway", "Collection status", "Controlled errors"))
        self.summary_card.layout.addWidget(self.summary)
        self.layout.addWidget(self.summary_card)
        self.routes_card = Card("IPv4 Main-table Routes")
        self.routes = DataTable()
        self.model = RowsTableModel(("Route",))
        self.routes.setModel(self.model)
        self.routes_card.layout.addWidget(self.routes)
        self.layout.addWidget(self.routes_card)
        note = QLabel(
            "Scope is the captured IPv4 main table only. IPv6 routes, policy routing, other tables, multipath selection, "
            "route selection and gateway reachability remain undetermined. Gatewayless routes can be intentional."
        )
        note.setWordWrap(True)
        note.setObjectName("SecondaryText")
        self.layout.addWidget(note)
        self.layout.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        snapshot = self.state.snapshot
        result = None
        value = None
        status = "Not run"
        if snapshot is not None:
            result = snapshot.routing
        if result is not None:
            value = result.value
            status = enum_text(result.status)
        self.summary.set_value("Collection status", status)
        hostname = "—"
        interface = "—"
        ip_address = "—"
        gateway = "—"
        if value is not None:
            hostname = fallback(value.hostname)
            interface = fallback(value.interface)
            ip_address = fallback(value.ip_address)
            gateway = fallback(value.gateway)
        self.summary.set_value("Hostname", hostname)
        self.summary.set_value("Interface", interface)
        self.summary.set_value("IPv4 address", ip_address)
        self.summary.set_value("Gateway", gateway)
        errors = []
        rows = []
        if value is not None:
            for field, code in value.error_codes.items():
                errors.append(field + ": " + code)
            if value.routes is not None:
                for route in value.routes:
                    rows.append((route,))
        self.summary.set_value("Controlled errors", safe_join(errors))
        self.model.set_rows(rows)


class DnsView(ViewPage):
    def __init__(self, state, parent=None) -> None:
        super().__init__("DNS", "Resolver configuration, system lookup, direct DNS response data and independent IP families.", parent)
        self.state = state
        self.configuration_card = Card("Local Resolver Configuration")
        self.configuration = KeyValueList(("Source", "Nameservers", "Search domains", "Global servers", "Collection status"))
        self.configuration_card.layout.addWidget(self.configuration)
        self.layout.addWidget(self.configuration_card)
        self.measurement_card = Card("Queries & Response Data")
        self.measurements = DataTable()
        self.measurement_model = RowsTableModel(("Operation", "Target", "Execution", "DNS status", "Resolved", "Address / answers", "Latency", "Error"))
        self.measurements.setModel(self.measurement_model)
        self.measurement_card.layout.addWidget(self.measurements)
        self.layout.addWidget(self.measurement_card)
        self.address_card = Card("Address Lookups")
        self.addresses = DataTable()
        self.address_model = RowsTableModel(("Hostname", "Family", "Execution", "Addresses", "Error code", "Error"))
        self.addresses.setModel(self.address_model)
        self.address_card.layout.addWidget(self.addresses)
        self.layout.addWidget(self.address_card)
        note = QLabel(
            "System name resolution (getent/NSS), direct DNS queries (dig) and per-family address lookups are distinct "
            "measurements. DNS response codes are not transport failures; empty answers are observations."
        )
        note.setWordWrap(True)
        note.setObjectName("SecondaryText")
        self.layout.addWidget(note)
        self.layout.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        snapshot = self.state.snapshot
        configuration_result = None
        configuration = None
        if snapshot is not None:
            configuration_result = snapshot.dns_configuration
        if configuration_result is not None:
            configuration = configuration_result.value
        configuration_status = "Not collected"
        if configuration_result is not None:
            configuration_status = enum_text(configuration_result.status)
        source = "—"
        nameservers = "—"
        search_domains = "—"
        global_servers = "—"
        if configuration is not None:
            source = fallback(configuration.resolv_conf_source)
            nameservers = safe_join(configuration.nameservers)
            search_domains = safe_join(configuration.search_domains)
            global_servers = safe_join(configuration.global_servers)
        self.configuration.set_value("Collection status", configuration_status)
        self.configuration.set_value("Source", source)
        self.configuration.set_value("Nameservers", nameservers)
        self.configuration.set_value("Search domains", search_domains)
        self.configuration.set_value("Global servers", global_servers)
        measurement_rows = []
        address_rows = []
        if snapshot is not None:
            query = snapshot.dns_query
            value = query.value
            query_execution = enum_text(query.status)
            query_resolved = "—"
            query_address = "—"
            query_error = safe_join(issue_codes(query))
            if value is not None:
                query_execution = enum_text(value.execution_status)
                query_resolved = fallback(value.resolved)
                query_address = fallback(value.ip_address)
                query_error = fallback(value.error_code, value.error)
            measurement_rows.append((
                query.operation_id, query.target, query_execution, "System resolver", query_resolved,
                query_address, "Not measured", query_error,
            ))
            latency = snapshot.dns_latency
            value = latency.value
            latency_execution = enum_text(latency.status)
            dns_status = "—"
            resolved = "—"
            answer_count = "—"
            latency_value = "—"
            latency_error = safe_join(issue_codes(latency))
            if value is not None:
                latency_execution = enum_text(value.execution_status)
                dns_status = fallback(value.dns_status)
                resolved = fallback(value.resolved)
                answer_count = fallback(value.answer_count)
                latency_error = fallback(value.error_code, value.error)
                if value.dns_latency_ms is not None:
                    latency_value = f"{value.dns_latency_ms:.3f} ms"
            measurement_rows.append((
                latency.operation_id, latency.target, latency_execution, dns_status, resolved,
                answer_count, latency_value, latency_error,
            ))
            for result in snapshot.dns_addresses:
                value = result.value
                if value is None:
                    address_rows.append((result.target, "—", enum_text(result.status), "—", safe_join(issue_codes(result)), "—"))
                    continue
                for family in (value.ipv4, value.ipv6):
                    if family is not None:
                        address_rows.append((result.target, f"IPv{family.family}", enum_text(family.execution_status), safe_join(family.addresses), family.error_code, family.error))
        self.measurement_model.set_rows(measurement_rows)
        self.address_model.set_rows(address_rows)


class SecurityCenterView(ViewPage):
    def __init__(self, state, parent=None) -> None:
        super().__init__("Security Center", "Read-only security findings and listening-socket observations from the current snapshot.", parent)
        self.state = state
        warning = QLabel(
            "Netrivux does not prevent attacks, identify malware, establish external reachability or prove that a socket "
            "is vulnerable. Port-based names, when present elsewhere in the backend, are hints rather than process identities."
        )
        warning.setWordWrap(True)
        warning.setObjectName("SecondaryText")
        self.layout.addWidget(warning)
        self.findings_card = Card("Backend Security Findings")
        self.findings = DataTable()
        self.finding_model = RowsTableModel(("Rule", "Severity", "Target", "Finding", "Evidence items"))
        self.findings.setModel(self.finding_model)
        self.findings_card.layout.addWidget(self.findings)
        self.layout.addWidget(self.findings_card)
        self.sockets_card = Card("Listening TCP & Unconnected UDP Sockets")
        self.sockets = DataTable()
        self.socket_model = RowsTableModel(("Protocol", "State", "Local address", "Local port", "Peer address", "Peer port"))
        self.sockets.setModel(self.socket_model)
        self.sockets_card.layout.addWidget(self.sockets)
        self.layout.addWidget(self.sockets_card)
        self.layout.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        report = self.state.report
        finding_rows = []
        if report is not None:
            for finding in report.findings:
                if finding.rule_id.startswith("SEC_"):
                    finding_rows.append((finding.rule_id, enum_text(finding.severity), finding.target, finding.title, len(finding.evidence)))
        self.finding_model.set_rows(finding_rows)
        snapshot = self.state.snapshot
        sockets = None
        if snapshot is not None:
            sockets = snapshot.listening_sockets.value
        socket_rows = []
        if sockets is not None:
            for item in sockets:
                socket_rows.append((item.protocol, item.state, item.local_address, item.local_port, item.peer_address, item.peer_port))
        self.socket_model.set_rows(socket_rows)
