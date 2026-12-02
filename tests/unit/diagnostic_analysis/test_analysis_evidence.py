"""Unit tests for building analysis evidence from snapshot observations (phase 15.2)."""

from datetime import datetime, timedelta, timezone

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.context import build_analysis_context, operation_results
from network_diagnostic.diagnostic_analysis.evidence import (
    address_lookup_evidence, collection_evidence, dns_configuration_evidence, dns_latency_evidence,
    dns_query_evidence, interface_statistics_evidence, interfaces_evidence, local_addresses_evidence,
    ping_evidence, routing_evidence, snapshot_budget_evidence, snapshot_evidence, socket_target, sockets_evidence,
    system_info_evidence,
)
from network_diagnostic.diagnostic_analysis.models import MAX_TARGET_LENGTH, MAX_TEXT_LENGTH, Evidence
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult, LinkDnsServers,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
    NetworkInterface, TrafficCounters,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult, DiagnosticSnapshot
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus

S = CollectionStatus
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"


def build_result(operation_id, status, value=None, issues=(), target=None):
    """A validated CollectionResult; issues are (code, field) pairs."""
    kind = operation_id
    if operation_id.startswith("ping."):
        kind = "ping"
    elif operation_id.startswith("dns.addresses:"):
        kind = "dns.addresses"
    issue_objects = []
    for code, field in issues:
        issue_objects.append(CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field))
    timing = {"started_at": T0, "finished_at": T0 + timedelta(seconds=1), "duration_seconds": 1.0}
    if status in (S.NOT_COLLECTED, S.UNSUPPORTED):
        timing = {}
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target, status=status,
        value=value, issues=tuple(issue_objects), **timing,
    )


def values_of(items, field, target=None):
    """Values of the evidence with this field and target, in order."""
    found = []
    for item in items:
        if item.field == field and item.target == target:
            found.append(item.value)
    return found


def single(items, field, target=None):
    """The only evidence with this field and target."""
    found = []
    for item in items:
        if item.field == field and item.target == target:
            found.append(item)
    assert len(found) == 1, (field, target, found)
    return found[0]


def fields_of(items):
    found = []
    for item in items:
        found.append(item.field)
    return found


def assert_all_evidence(items):
    assert type(items) is tuple
    for item in items:
        assert type(item) is Evidence


# Collection status and issues


def test_collection_evidence_names_the_status_and_every_controlled_issue():
    issues = (("command_not_found", "routes"), ("dependency_unavailable", "gateway"))
    result = build_result("routing", S.PARTIAL, RoutingSnapshot(hostname="host"), issues)

    assert collection_evidence(result) == (
        Evidence("routing", "collection_status", "partial"),
        Evidence("routing", "routes.issue_code", "command_not_found"),
        Evidence("routing", "gateway.issue_code", "dependency_unavailable"),
    )


def test_completed_measurement_with_total_loss_is_evidence_of_loss():
    value = PingResult(
        target="internet", execution_status=ExecutionStatus.COMPLETED, packets_sent=4, packets_received=0,
        packet_loss_percent=100.0, reachable=False, packet_loss_status=PacketLossStatus.TOTAL_LOSS, icmp_errors=0,
    )
    items = ping_evidence(build_result("ping.internet", S.COMPLETED, value, target="internet"))

    assert_all_evidence(items)
    assert single(items, "collection_status", "internet").value == "completed"
    assert single(items, "packet_loss_percent", "internet") == Evidence(
        "ping.internet", "packet_loss_percent", 100.0, "internet", "%",
    )
    assert single(items, "packets_received", "internet") == Evidence(
        "ping.internet", "packets_received", 0, "internet", "packets",
    )
    assert single(items, "reachable", "internet").value is False
    assert single(items, "packet_loss_status", "internet").value == "total_loss"
    assert single(items, "icmp_errors", "internet").value == 0
    # Round-trip times were not measured: None, never 0.
    for field in ("min_rtt_ms", "avg_rtt_ms", "max_rtt_ms", "mdev_ms"):
        item = single(items, field, "internet")
        assert item.value is None
        assert item.unit == "ms"


def test_ping_that_could_not_run_has_no_loss_or_reachability_evidence():
    result = build_result("ping.internet", S.UNAVAILABLE, issues=(("command_not_found", None),), target="internet")

    items = ping_evidence(result)

    assert items == (
        Evidence("ping.internet", "collection_status", "unavailable", "internet"),
        Evidence("ping.internet", "issue_code", "command_not_found", "internet"),
    )


@pytest.mark.parametrize(("status", "code"), [
    (S.TIMEOUT, "command_timeout"),
    (S.TIMEOUT, "time_budget_interrupted"),
    (S.NOT_COLLECTED, "not_requested"),
    (S.NOT_COLLECTED, "time_budget_exhausted"),
    (S.FAILED, "command_permission_denied"),
    (S.UNSUPPORTED, "unsupported_platform"),
])
def test_unsuccessful_ping_has_only_collection_evidence(status, code):
    result = build_result("ping.gateway", status, issues=((code, None),), target="gateway")

    assert fields_of(ping_evidence(result)) == ["collection_status", "issue_code"]
    assert values_of(ping_evidence(result), "issue_code", "gateway") == [code]


# DNS


def test_dns_query_keeps_an_unresolved_name_apart_from_a_failed_query():
    value = DnsQueryResult(hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=False)
    observed = dns_query_evidence(build_result("dns.query", S.COMPLETED, value, target="example.com"))
    failed = dns_query_evidence(
        build_result("dns.query", S.FAILED, issues=(("command_execution_failed", None),), target="example.com"),
    )

    assert single(observed, "resolved", "example.com").value is False
    assert single(observed, "ip_address", "example.com").value is None
    assert fields_of(failed) == ["collection_status", "issue_code"]


def test_dns_latency_evidence_keeps_status_answer_count_and_latency():
    value = DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, dns_status="NXDOMAIN",
        resolved=False, dns_latency_ms=12.5, answer_count=0,
    )
    items = dns_latency_evidence(build_result("dns.latency", S.COMPLETED, value, target="example.com"))

    assert single(items, "dns_status", "example.com").value == "NXDOMAIN"
    assert single(items, "answer_count", "example.com").value == 0
    assert single(items, "dns_latency_ms", "example.com") == Evidence(
        "dns.latency", "dns_latency_ms", 12.5, "example.com", "ms",
    )
    assert single(items, "resolved", "example.com").value is False


def test_dns_no_response_is_a_controlled_failure_not_a_dns_status():
    result = build_result("dns.latency", S.FAILED, issues=(("dns_no_response", None),), target="example.com")

    items = dns_latency_evidence(result)

    assert values_of(items, "issue_code", "example.com") == ["dns_no_response"]
    assert values_of(items, "dns_status", "example.com") == []


def family(version, addresses):
    return AddressFamilyResult(family=version, execution_status=ExecutionStatus.COMPLETED, addresses=list(addresses))


def test_address_lookup_keeps_families_apart_and_an_empty_family_is_an_observation():
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, ipv4_addresses=[],
        ipv6_addresses=["2001:db8::80", "2001:db8::80", "2001:db8::81"],
        ipv4=family(4, []), ipv6=family(6, ["2001:db8::80", "2001:db8::80", "2001:db8::81"]),
    )
    items = address_lookup_evidence(build_result("dns.addresses:example.com", S.COMPLETED, value, target="example.com"))

    assert single(items, "collection_status", "example.com").operation_id == "dns.addresses"
    assert values_of(items, "ipv4.execution_status", "example.com") == ["completed"]
    assert values_of(items, "ipv4.address_count", "example.com") == [0]
    assert values_of(items, "ipv4.address", "example.com") == []
    assert values_of(items, "ipv6.address_count", "example.com") == [3]
    assert values_of(items, "ipv6.address", "example.com") == ["2001:db8::80", "2001:db8::81"]


def test_partial_address_lookup_keeps_the_completed_family_and_the_failure_cause():
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.TIMEOUT, ipv4_addresses=["192.0.2.80"],
        ipv6_addresses=[], ipv4=family(4, ["192.0.2.80"]),
        ipv6=AddressFamilyResult(family=6, execution_status=ExecutionStatus.TIMEOUT, error_code="command_timeout"),
    )
    result = build_result(
        "dns.addresses:example.com", S.PARTIAL, value, (("command_timeout", "ipv6"),), target="example.com",
    )

    items = address_lookup_evidence(result)

    assert values_of(items, "ipv4.address", "example.com") == ["192.0.2.80"]
    assert values_of(items, "ipv6.issue_code", "example.com") == ["command_timeout"]
    assert values_of(items, "ipv6.execution_status", "example.com") == ["timeout"]
    assert values_of(items, "ipv6.address_count", "example.com") == []


def test_family_skipped_by_the_time_budget_is_not_an_empty_answer():
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.SKIPPED, ipv4_addresses=["192.0.2.80"],
        ipv6_addresses=[], ipv4=family(4, ["192.0.2.80"]),
        ipv6=AddressFamilyResult(family=6, execution_status=ExecutionStatus.SKIPPED, error_code="time_budget_exhausted"),
    )
    result = build_result(
        "dns.addresses:example.com", S.PARTIAL, value, (("time_budget_exhausted", "ipv6"),), target="example.com",
    )

    items = address_lookup_evidence(result)

    assert values_of(items, "ipv6.execution_status", "example.com") == ["skipped"]
    assert values_of(items, "ipv6.address_count", "example.com") == []


def test_address_lookup_without_family_details_adds_no_family_evidence():
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, ipv4_addresses=["192.0.2.80"],
    )
    items = address_lookup_evidence(build_result("dns.addresses:example.com", S.COMPLETED, value, target="example.com"))

    assert fields_of(items) == ["collection_status"]


def test_long_hostname_is_the_target_not_part_of_the_operation_identifier():
    hostname = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + ".example"
    result = build_result(
        "dns.addresses:" + hostname, S.FAILED, issues=(("parsing_failed", "ipv4"), ("parsing_failed", "ipv6")),
        target=hostname,
    )

    items = address_lookup_evidence(result)

    assert items[0] == Evidence("dns.addresses", "collection_status", "failed", hostname)
    assert values_of(items, "ipv4.issue_code", hostname) == ["parsing_failed"]


# Routing


def routing(status=S.COMPLETED, issues=(), **fields):
    return build_result("routing", status, RoutingSnapshot(**fields), issues)


def test_routing_evidence_with_default_route_is_ipv4_and_leaves_out_the_hostname():
    result = routing(
        hostname="host", interface="eth0", ip_address="192.0.2.10", gateway="192.0.2.1",
        routes=["default via 192.0.2.1 dev eth0", "192.0.2.0/24 dev eth0"],
    )

    items = routing_evidence(result)

    assert items[1:] == (
        Evidence("routing", "route_count", 2, "ipv4"),
        Evidence("routing", "default_route", True, "ipv4"),
        Evidence("routing", "interface", "eth0", "ipv4"),
        Evidence("routing", "ip_address", "192.0.2.10", "ipv4"),
        Evidence("routing", "gateway", "192.0.2.1", "ipv4"),
    )
    assert "hostname" not in fields_of(items)


def test_empty_routing_table_that_was_read_is_not_a_read_failure():
    items = routing_evidence(routing(hostname="host", routes=[]))

    assert single(items, "route_count", "ipv4").value == 0
    assert single(items, "default_route", "ipv4").value is False
    assert single(items, "gateway", "ipv4").value is None
    assert values_of(items, "routes.issue_code") == []


def test_default_route_without_gateway_is_an_observed_missing_gateway():
    items = routing_evidence(routing(hostname="host", interface="ppp0", routes=["default dev ppp0 scope link"]))

    assert single(items, "default_route", "ipv4").value is True
    assert single(items, "gateway", "ipv4").value is None


def test_failed_routing_table_has_no_route_or_gateway_values():
    issues = (
        ("command_timeout", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    )
    items = routing_evidence(routing(S.PARTIAL, issues, hostname="host"))

    assert fields_of(items) == [
        "collection_status", "routes.issue_code", "interface.issue_code", "ip_address.issue_code",
        "gateway.issue_code",
    ]


def test_unparsable_default_route_keeps_the_route_count_only():
    issues = (("parsing_failed", "interface"), ("parsing_failed", "gateway"))
    items = routing_evidence(routing(S.PARTIAL, issues, routes=["default nexthop via 192.0.2.1 dev eth0"]))

    assert single(items, "route_count", "ipv4").value == 1
    assert values_of(items, "default_route", "ipv4") == []
    assert values_of(items, "gateway", "ipv4") == []
    assert single(items, "ip_address", "ipv4").value is None


def test_routing_that_failed_entirely_has_only_collection_evidence():
    result = build_result("routing", S.FAILED, issues=(("command_failed", "routes"), ("command_failed", "hostname")))

    assert fields_of(routing_evidence(result)) == ["collection_status", "routes.issue_code", "hostname.issue_code"]


# Interfaces, sockets and addresses


def test_network_manager_devices_are_targeted_by_name_without_the_connection_name():
    devices = [
        NetworkInterface(device="eth0", interface_type="ethernet", state="connected", connection="Home WiFi"),
        NetworkInterface(device="wlan0", interface_type="wifi", state="unavailable", connection=None),
        NetworkInterface(device=None, interface_type="loopback", state="unmanaged"),
        NetworkInterface(device="bad name", interface_type="ethernet", state="connected"),
    ]
    items = interfaces_evidence(build_result("interfaces", S.COMPLETED, devices))

    assert single(items, "state", "eth0").value == "connected"
    assert single(items, "state", "wlan0").value == "unavailable"
    assert single(items, "interface_type", "wlan0").value == "wifi"
    assert single(items, "device_count").value == 4
    assert single(items, "unnamed_device_count").value == 2
    for item in items:
        assert item.value != "Home WiFi"


def test_overlong_device_text_is_missing_evidence_not_an_analysis_failure():
    # Phase 16.9: snapshot validation does not bound these texts, so a value
    # longer than evidence allows is recorded as missing instead of raising.
    limit = "t" * MAX_TEXT_LENGTH
    overlong = "t" * (MAX_TEXT_LENGTH + 1)
    devices = [
        NetworkInterface(device="eth0", interface_type=overlong, state=overlong),
        NetworkInterface(device="eth1", interface_type=limit, state=limit),
    ]
    items = interfaces_evidence(build_result("interfaces", S.COMPLETED, devices))

    assert single(items, "interface_type", "eth0").value is None
    assert single(items, "state", "eth0").value is None
    assert single(items, "interface_type", "eth1").value == limit
    assert single(items, "state", "eth1").value == limit
    assert single(items, "device_count").value == 2


def test_missing_network_manager_is_not_an_interface_failure():
    result = build_result("interfaces", S.UNAVAILABLE, issues=(("command_not_found", None),))

    assert interfaces_evidence(result) == (
        Evidence("interfaces", "collection_status", "unavailable"),
        Evidence("interfaces", "issue_code", "command_not_found"),
    )


def test_empty_device_list_is_an_observation():
    items = interfaces_evidence(build_result("interfaces", S.COMPLETED, []))

    assert single(items, "device_count").value == 0


def test_listening_sockets_are_targeted_by_protocol_address_and_port():
    sockets = [
        ListeningSocket(protocol="tcp", state="LISTEN", local_address="0.0.0.0", local_port="22"),
        ListeningSocket(protocol="udp", state="UNCONN", local_address="[::]", local_port="53"),
        ListeningSocket(protocol="tcp", state="LISTEN", local_address="[fe80::1%eth0]", local_port="8080"),
        ListeningSocket(protocol=None, state="LISTEN", local_address="127.0.0.1", local_port="631"),
    ]
    items = sockets_evidence(build_result("listening_sockets", S.COMPLETED, sockets))

    assert single(items, "state", "tcp:0.0.0.0:22").value == "LISTEN"
    assert single(items, "state", "udp:[::]:53").value == "UNCONN"
    assert single(items, "state", "tcp:[fe80::1%eth0]:8080").value == "LISTEN"
    # Phase 16.4-16.7: the parts of the target are evidence of their own, as reported.
    assert single(items, "protocol", "udp:[::]:53").value == "udp"
    assert single(items, "local_address", "udp:[::]:53").value == "[::]"
    assert single(items, "local_port", "udp:[::]:53").value == "53"
    assert single(items, "local_address", "tcp:[fe80::1%eth0]:8080").value == "[fe80::1%eth0]"
    assert values_of(items, "local_address", None) == []
    assert single(items, "socket_count").value == 4
    assert single(items, "untargeted_socket_count").value == 1


def test_overlong_socket_state_is_missing_evidence_not_an_analysis_failure():
    sockets = [
        ListeningSocket(protocol="tcp", state="S" * (MAX_TEXT_LENGTH + 1), local_address="0.0.0.0", local_port="22"),
        ListeningSocket(protocol="udp", state="S" * MAX_TEXT_LENGTH, local_address="[::]", local_port="53"),
    ]
    items = sockets_evidence(build_result("listening_sockets", S.COMPLETED, sockets))

    assert single(items, "state", "tcp:0.0.0.0:22").value is None
    assert single(items, "local_port", "tcp:0.0.0.0:22").value == "22"
    assert single(items, "state", "udp:[::]:53").value == "S" * MAX_TEXT_LENGTH
    assert single(items, "untargeted_socket_count").value == 0


def test_socket_target_is_not_built_from_missing_or_overlong_parts():
    assert socket_target(ListeningSocket(protocol="tcp", local_address="0.0.0.0")) is None
    protocol = "t" * (MAX_TARGET_LENGTH - len(":0.0.0.0:22") + 1)
    assert socket_target(ListeningSocket(protocol=protocol, local_address="0.0.0.0", local_port="22")) is None
    shorter = "t" * (MAX_TARGET_LENGTH - len(":0.0.0.0:22"))
    assert len(socket_target(ListeningSocket(protocol=shorter, local_address="0.0.0.0", local_port="22"))) == (
        MAX_TARGET_LENGTH
    )


def test_no_listening_sockets_is_an_observation():
    items = sockets_evidence(build_result("listening_sockets", S.COMPLETED, []))

    assert single(items, "socket_count").value == 0


def test_failed_socket_listing_is_not_an_empty_socket_list():
    result = build_result("listening_sockets", S.FAILED, issues=(("parsing_failed", None),))

    items = sockets_evidence(result)

    assert fields_of(items) == ["collection_status", "issue_code"]
    assert values_of(items, "socket_count") == []


def address(version, text, prefix, scope):
    return LocalAddress(family=version, address=text, prefix_length=prefix, scope=scope)


def test_local_addresses_are_kept_per_interface_family_and_scope():
    configuration = LocalIpConfiguration(interfaces=[
        InterfaceAddresses(interface_index=1, interface_name="lo", addresses=[address(4, "127.0.0.1", 8, "host")]),
        InterfaceAddresses(interface_index=2, interface_name="eth0", addresses=[
            address(4, "192.0.2.10", 24, "global"), address(6, "fe80::10", 64, "link"),
        ]),
        InterfaceAddresses(interface_index=3, interface_name="eth1", addresses=[address(6, "2001:db8::10", 64, None)]),
        InterfaceAddresses(interface_index=4, interface_name="wlan0"),
    ])
    items = local_addresses_evidence(build_result("local_addresses", S.COMPLETED, configuration))

    assert values_of(items, "ipv4.host_address", "lo") == ["127.0.0.1/8"]
    assert values_of(items, "ipv4.global_address", "eth0") == ["192.0.2.10/24"]
    # A link-local IPv6 address only: no global IPv6 address is claimed.
    assert values_of(items, "ipv6.link_address", "eth0") == ["fe80::10/64"]
    assert values_of(items, "ipv6.global_address", "eth0") == []
    assert values_of(items, "ipv6.address", "eth1") == ["2001:db8::10/64"]
    assert values_of(items, "ipv6.address_count", "eth0") == [1]
    assert values_of(items, "ipv4.address_count", "eth1") == [0]
    assert values_of(items, "ipv4.address_count", "wlan0") == [0]
    assert values_of(items, "ipv6.address_count", "wlan0") == [0]
    assert single(items, "interface_count").value == 4


def test_partial_local_addresses_keep_valid_entries_and_count_rejected_ones():
    configuration = LocalIpConfiguration(
        interfaces=[InterfaceAddresses(
            interface_index=2, interface_name="eth0", addresses=[address(4, "192.0.2.10", 24, "global")],
            rejected_address_count=1,
        )],
        rejected_interface_count=1,
    )
    issues = (("parsing_failed", "interfaces"), ("parsing_failed", "addresses"))
    items = local_addresses_evidence(build_result("local_addresses", S.PARTIAL, configuration, issues))

    assert values_of(items, "interfaces.issue_code") == ["parsing_failed"]
    assert values_of(items, "addresses.issue_code") == ["parsing_failed"]
    assert values_of(items, "ipv4.global_address", "eth0") == ["192.0.2.10/24"]
    assert values_of(items, "rejected_address_count", "eth0") == [1]
    assert single(items, "rejected_interface_count").value == 1


def test_failed_local_addresses_have_only_collection_evidence():
    result = build_result("local_addresses", S.FAILED, issues=(("parsing_failed", None),))

    assert fields_of(local_addresses_evidence(result)) == ["collection_status", "issue_code"]


# DNS configuration


def test_traditional_resolv_conf_without_systemd_resolved():
    configuration = DnsConfiguration(
        resolv_conf_source="/etc/resolv.conf", nameservers=["192.0.2.53", "2001:db8::53"],
        search_domains=["corp.example"],
    )
    items = dns_configuration_evidence(build_result("dns_configuration", S.COMPLETED, configuration))

    assert single(items, "resolv_conf_source").value == "/etc/resolv.conf"
    assert single(items, "nameserver_count").value == 2
    assert single(items, "nameserver.1").value == "192.0.2.53"
    assert single(items, "nameserver.2").value == "2001:db8::53"
    assert single(items, "search_domain_count").value == 1
    for item in items:
        assert item.value != "corp.example"
        assert not item.field.startswith("global_server")


def test_systemd_resolved_servers_are_kept_per_link():
    configuration = DnsConfiguration(
        resolv_conf_source="/run/systemd/resolve/stub-resolv.conf", nameservers=["127.0.0.53"], search_domains=[],
        global_servers=[], link_servers=[
            LinkDnsServers(interface_index=2, interface_name="eth0", servers=["192.0.2.53"]),
            LinkDnsServers(interface_index=3, interface_name="wlan0", servers=["2001:db8::53", "192.0.2.54"]),
        ],
    )
    items = dns_configuration_evidence(build_result("dns_configuration", S.COMPLETED, configuration))

    assert single(items, "global_server_count").value == 0
    assert single(items, "link_server.1", "eth0").value == "192.0.2.53"
    assert single(items, "link_server_count", "wlan0").value == 2
    assert single(items, "link_server.2", "wlan0").value == "192.0.2.54"
    assert single(items, "unsupported_server_count").value == 0


def test_failed_resolvectl_keeps_the_resolv_conf_part():
    configuration = DnsConfiguration(
        resolv_conf_source="/run/systemd/resolve/stub-resolv.conf", nameservers=["127.0.0.53"], search_domains=[],
    )
    result = build_result(
        "dns_configuration", S.PARTIAL, configuration, (("command_not_found", "resolver_servers"),),
    )

    items = dns_configuration_evidence(result)

    assert single(items, "nameserver.1").value == "127.0.0.53"
    assert values_of(items, "resolver_servers.issue_code") == ["command_not_found"]
    assert values_of(items, "global_server_count") == []


def test_missing_resolv_conf_has_only_collection_evidence():
    result = build_result("dns_configuration", S.UNAVAILABLE, issues=(("file_missing", None),))

    assert fields_of(dns_configuration_evidence(result)) == ["collection_status", "issue_code"]


# Interface statistics


def test_interface_statistics_keep_link_states_apart_and_unknown_is_not_down():
    report = InterfaceStatisticsReport(interfaces=[
        InterfaceStatistics(
            interface_index=1, interface_name="lo", mtu=65536, operational_state="UNKNOWN",
            administrative_up=True, lower_up=True, statistics_source="stats64",
            rx=TrafficCounters(bytes=1000, packets=10, errors=0, dropped=0),
            tx=TrafficCounters(bytes=1000, packets=10, errors=0, dropped=None),
        ),
        InterfaceStatistics(
            interface_index=2, interface_name="eth0", mtu=1500, operational_state="DOWN",
            administrative_up=True, lower_up=False,
        ),
    ])
    items = interface_statistics_evidence(build_result("interface_statistics", S.COMPLETED, report))

    assert single(items, "operational_state", "lo").value == "UNKNOWN"
    assert single(items, "administrative_up", "eth0").value is True
    assert single(items, "lower_up", "eth0").value is False
    assert single(items, "operational_state", "eth0").value == "DOWN"
    assert single(items, "rx.errors", "lo") == Evidence("interface_statistics", "rx.errors", 0, "lo", "packets")
    assert single(items, "tx.dropped", "lo").value is None
    assert single(items, "mtu", "eth0").unit == "bytes"
    # No counters were reported for eth0: no counter evidence, not zeros.
    assert values_of(items, "rx.bytes", "eth0") == []
    assert single(items, "statistics_source", "eth0").value is None
    assert single(items, "interface_count").value == 2


def test_partial_interface_statistics_report_the_invalid_field_count():
    report = InterfaceStatisticsReport(interfaces=[
        InterfaceStatistics(interface_index=2, interface_name="eth0", mtu=None, invalid_field_count=1),
    ])
    result = build_result("interface_statistics", S.PARTIAL, report, (("parsing_failed", "fields"),))

    items = interface_statistics_evidence(result)

    assert values_of(items, "fields.issue_code") == ["parsing_failed"]
    assert single(items, "invalid_field_count", "eth0").value == 1
    assert single(items, "mtu", "eth0").value is None


def test_unavailable_interface_statistics_have_only_collection_evidence():
    result = build_result("interface_statistics", S.UNAVAILABLE, issues=(("command_untrusted", None),))

    assert fields_of(interface_statistics_evidence(result)) == ["collection_status", "issue_code"]


# System information


def test_system_info_is_background_evidence_without_the_hostname():
    info = SystemInfo(
        operating_system="Linux", distribution_id="debian", distribution_version_id="13",
        kernel_release="6.12.0-1-amd64", architecture="x86_64", hostname="workstation",
        issues=(SystemInfoIssue("distribution_name", "invalid_value"),),
    )

    items = system_info_evidence(info)

    assert single(items, "distribution_id") == Evidence("system_info", "distribution_id", "debian")
    assert single(items, "distribution_version_id").value == "13"
    assert single(items, "distribution_name.issue_code").value == "invalid_value"
    for item in items:
        assert item.value != "workstation"


def test_missing_os_release_is_reported_with_its_controlled_code():
    info = SystemInfo(operating_system="Linux", issues=(SystemInfoIssue("os_release", "source_missing"),))

    items = system_info_evidence(info)

    assert single(items, "distribution_id").value is None
    assert single(items, "os_release.issue_code").value == "source_missing"


def test_system_info_that_was_not_collected_gives_no_evidence():
    assert system_info_evidence(None) == ()


def test_system_info_evidence_rejects_other_objects():
    with pytest.raises(ValueError) as caught:
        system_info_evidence({"distribution_id": "debian"})

    assert str(caught.value) == "system_info must be SystemInfo or None"


# Whole snapshot


def test_every_operation_of_a_snapshot_has_collection_evidence():
    snapshot = DiagnosticSnapshot(
        schema_version=1, snapshot_id=SNAPSHOT_ID, started_at=T0, finished_at=T0 + timedelta(seconds=3),
        duration_seconds=3.0,
        routing=routing(hostname="host", routes=[]),
        interfaces=build_result("interfaces", S.UNAVAILABLE, issues=(("command_not_found", None),)),
        listening_sockets=build_result("listening_sockets", S.NOT_COLLECTED, issues=(("not_requested", None),)),
        pings=(build_result("ping.gateway", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),), target="gateway"),),
        dns_query=build_result("dns.query", S.TIMEOUT, issues=(("command_timeout", None),), target="example.com"),
        dns_latency=build_result(
            "dns.latency", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),), target="example.com",
        ),
        dns_addresses=(),
        time_budget_seconds=2.0, time_budget_exhausted=True,
    )
    context = build_analysis_context(snapshot)

    statuses = []
    for result in operation_results(context):
        items = collection_evidence(result)
        statuses.append((items[0].operation_id, items[0].value))

    assert statuses == [
        ("routing", "completed"), ("interfaces", "unavailable"), ("listening_sockets", "not_collected"),
        ("ping.gateway", "not_collected"), ("dns.query", "timeout"), ("dns.latency", "not_collected"),
    ]


# --- Snapshot time budget (phase 16.1) -----------------------------------------------


@pytest.mark.parametrize(("budget", "exhausted"), [(None, False), (30.0, False), (5, True)])
def test_snapshot_budget_evidence_reports_the_real_budget_fields(make_context, budget, exhausted):
    context = make_context(time_budget_seconds=budget, time_budget_exhausted=exhausted)

    items = snapshot_budget_evidence(context.snapshot)

    assert items == (
        Evidence("snapshot", "time_budget_seconds", budget, None, "s"),
        Evidence("snapshot", "time_budget_exhausted", exhausted),
    )
    # A missing budget stays None, never 0, and the evidence is known to the engine.
    assert snapshot_evidence(context)[:2] == items


# Phase 16.10.1: the socket target must identify one (protocol, address, port) triple.


def test_socket_target_is_none_when_the_protocol_contains_a_colon():
    socket = ListeningSocket(protocol="tcp:1", state="LISTEN", local_address="::", local_port="22")

    assert socket_target(socket) is None


def test_socket_targets_of_colliding_rows_are_never_equal():
    first = ListeningSocket(protocol="tcp:1", state="LISTEN", local_address="::", local_port="22")
    second = ListeningSocket(protocol="tcp", state="LISTEN", local_address="1::", local_port="22")

    assert socket_target(first) is None
    assert socket_target(second) == "tcp:1:::22"


def test_socket_target_format_is_unchanged_without_a_colon_in_the_protocol():
    assert socket_target(ListeningSocket(protocol="tcp", local_address="0.0.0.0", local_port="22")) == "tcp:0.0.0.0:22"
    assert socket_target(ListeningSocket(protocol="udp", local_address="[::]", local_port="53")) == "udp:[::]:53"
    assert socket_target(ListeningSocket(protocol="tcp", local_address="[fe80::1%eth0]", local_port="*")) == (
        "tcp:[fe80::1%eth0]:*"
    )


def test_socket_with_a_colon_in_the_protocol_is_only_counted_as_untargeted():
    sockets = [
        ListeningSocket(protocol="tcp:1", state="LISTEN", local_address="::", local_port="22"),
        ListeningSocket(protocol="tcp", state="LISTEN", local_address="1::", local_port="22"),
    ]

    items = sockets_evidence(build_result("listening_sockets", S.COMPLETED, sockets))

    assert values_of(items, "protocol", "tcp:1:::22") == ["tcp"]
    assert values_of(items, "local_address", "tcp:1:::22") == ["1::"]
    assert single(items, "socket_count").value == 2
    assert single(items, "untargeted_socket_count").value == 1
