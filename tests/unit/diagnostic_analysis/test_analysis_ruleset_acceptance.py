"""Regression coverage for phases 16.4 to 16.7 through analyze_snapshot.

Synthetic, validated snapshots go through the whole chain with every
production rule. No command runs.
"""

import copy

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.evidence import snapshot_evidence
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Severity
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostic_analysis.rules import RULESET_VERSION
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatistics, InterfaceStatisticsReport, TrafficCounters,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
CATEGORIES = {
    "SYS": "collection", "NET": "icmp", "DNS": "dns", "LINK": "link", "SEC": "sockets",
    "IFACE": "interfaces", "IP": "local_ip", "ROUTE": "routing",
}
DEFAULT_ROUTE = ("ROUTE_001.ipv4", Severity.INFO)
DIAGNOSIS_PHRASES = (
    "healthy", "is secure", "is faulty", "is broken", "has failed", "root cause is", "outage was", "compromised.",
    "is vulnerable",
)


# --- Builders ------------------------------------------------------------------------


def no_reply(make_ping, target):
    return make_ping(target, received=0, loss=100.0, reachable=False, loss_status=PacketLossStatus.TOTAL_LOSS)


def counters(errors=0, dropped=0):
    return TrafficCounters(bytes=1000, packets=10, errors=errors, dropped=dropped)


def statistics(make_result, *interfaces):
    return make_result("interface_statistics", S.COMPLETED, InterfaceStatisticsReport(interfaces=list(interfaces)))


def link(index, name, rx=None, tx=None):
    if rx is None:
        rx = counters()
    if tx is None:
        tx = counters()
    return InterfaceStatistics(
        interface_index=index, interface_name=name, operational_state="UP", administrative_up=True, lower_up=True,
        rx=rx, tx=tx, statistics_source="stats64",
    )


def sockets(make_result, *items):
    values = []
    for protocol, state, address, port in items:
        values.append(ListeningSocket(protocol=protocol, state=state, local_address=address, local_port=port))
    return make_result("listening_sockets", S.COMPLETED, values)


def latency(make_result, status="NOERROR", answers=1):
    resolved = status == "NOERROR" and answers > 0
    value = DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, dns_status=status, resolved=resolved,
        dns_latency_ms=12.0, answer_count=answers,
    )
    return make_result("dns.latency", S.COMPLETED, value)


def family(version, addresses):
    return AddressFamilyResult(family=version, execution_status=ExecutionStatus.COMPLETED, addresses=list(addresses))


def lookup(make_result, ipv4, ipv6, hostname="example.com"):
    value = DnsAddressResult(
        hostname=hostname, execution_status=ExecutionStatus.COMPLETED, ipv4_addresses=list(ipv4),
        ipv6_addresses=list(ipv6), ipv4=family(4, ipv4), ipv6=family(6, ipv6),
    )
    return make_result("dns.addresses:" + hostname, S.COMPLETED, value)


def configuration(make_result, nameservers=("192.0.2.53",)):
    value = DnsConfiguration(resolv_conf_source="/etc/resolv.conf", nameservers=list(nameservers), search_domains=[])
    return make_result("dns_configuration", S.COMPLETED, value)


def healthy_sections(make_result, make_ping):
    """Every collected observation is usable and unremarkable."""
    return {
        "time_budget_seconds": 60.0,
        "pings": (make_ping("localhost"), make_ping("gateway"), make_ping("internet"), make_ping("google.com")),
        "dns_latency": latency(make_result),
        "dns_addresses": (lookup(make_result, ["192.0.2.80"], ["2001:db8::80"]),),
        "dns_configuration": configuration(make_result),
        "interface_statistics": statistics(make_result, link(1, "lo"), link(2, "eth0")),
        "listening_sockets": sockets(make_result, ("tcp", "LISTEN", "127.0.0.1", "631"), ("udp", "UNCONN", "[::1]", "53")),
    }


def analyse(make_context, make_result, make_ping, expected_conclusions=(), **changes):
    values = healthy_sections(make_result, make_ping)
    values.update(changes)
    context = make_context(**values)
    original = copy.deepcopy(context.snapshot)
    report = analyze_snapshot(context.snapshot)
    assert context.snapshot == original
    assert_report_invariants(report, context, expected_conclusions)
    return report


def assert_report_invariants(report, context, expected_conclusions):
    assert report.ruleset_version == RULESET_VERSION
    conclusion_ids = []
    for conclusion in report.conclusions:
        conclusion_ids.append(conclusion.conclusion_id)
    assert tuple(conclusion_ids) == expected_conclusions
    known = snapshot_evidence(context)
    matched = []
    for evaluation in report.evaluations:
        if evaluation.status is E.MATCHED:
            matched.append((evaluation.rule_id, evaluation.target))
    finding_ids = []
    for finding in report.findings:
        assert (finding.rule_id, finding.target) in matched
        assert finding.finding_id not in finding_ids
        finding_ids.append(finding.finding_id)
        assert finding.severity is not Severity.CRITICAL
        assert finding.category == CATEGORIES[finding.rule_id.split("_")[0]]
        for item in finding.evidence:
            assert item in known
        text = (finding.title + " " + finding.description).lower()
        for phrase in DIAGNOSIS_PHRASES:
            assert phrase not in text, text
        for character in finding.title + finding.description:
            assert 32 <= ord(character) <= 126


def found(report):
    items = []
    for finding in report.findings:
        items.append((finding.finding_id, finding.severity))
    return items


def status_of(report, rule_id, target):
    for evaluation in report.evaluations:
        if evaluation.rule_id == rule_id and evaluation.target == target:
            return evaluation.status
    raise AssertionError((rule_id, target))


def failed(make_result, operation_id, code, status=S.FAILED, field=None):
    return make_result(operation_id, status, issues=((code, field),))


# --- 16 A-L --------------------------------------------------------------------------


def test_a_every_available_diagnostic_succeeds(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping)

    assert found(report) == [DEFAULT_ROUTE]
    assert status_of(report, "NET_001", "ping.localhost") is E.NOT_MATCHED
    for rule_id in ("NET_004", "NET_006", "NET_009"):
        assert status_of(report, rule_id, "ping.gateway") is E.NOT_MATCHED
    assert status_of(report, "NET_005", "ping.internet") is E.NOT_MATCHED
    assert status_of(report, "DNS_008", "dns.addresses:example.com") is E.NOT_MATCHED
    assert status_of(report, "LINK_001", "eth0") is E.NOT_MATCHED
    assert status_of(report, "SEC_003", "tcp:127.0.0.1:631") is E.NOT_MATCHED


def test_b_external_icmp_target_silent_while_dns_works(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, pings=(
        make_ping("localhost"), make_ping("gateway"), no_reply(make_ping, "internet"),
    ))

    assert found(report) == [("NET_005.internet", Severity.WARNING), DEFAULT_ROUTE]
    assert "does not show that the internet is down" in report.findings[0].description
    assert status_of(report, "DNS_001", "dns.query") is E.NOT_MATCHED


def test_c_gateway_silent_while_external_target_answers(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, pings=(no_reply(make_ping, "gateway"), make_ping("internet")))

    assert found(report) == [("NET_004.gateway", Severity.WARNING), DEFAULT_ROUTE]
    assert status_of(report, "NET_005", "ping.internet") is E.NOT_MATCHED


def test_d_external_target_answers_but_no_dns_response(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, dns_latency=failed(make_result, "dns.latency", "dns_no_response"))

    assert found(report) == [("DNS_002.latency", Severity.WARNING), DEFAULT_ROUTE]
    assert status_of(report, "NET_005", "ping.internet") is E.NOT_MATCHED
    for rule_id in ("DNS_005", "DNS_006", "DNS_007"):
        assert status_of(report, rule_id, "dns.latency") is E.INSUFFICIENT_DATA


def test_e_one_address_family_lookup_fails(make_context, make_result, make_ping):
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.FAILED, ipv4_addresses=["192.0.2.80"],
        ipv4=family(4, ["192.0.2.80"]),
        ipv6=AddressFamilyResult(family=6, execution_status=ExecutionStatus.FAILED, error_code="parsing_failed"),
    )
    partial = make_result("dns.addresses:example.com", S.PARTIAL, value, (("parsing_failed", "ipv6"),))

    report = analyse(make_context, make_result, make_ping, dns_addresses=(partial,))

    assert found(report) == [("SYS_001.12.parsing_failed", Severity.WARNING), ("SYS_006.12.partial", Severity.INFO),
                             DEFAULT_ROUTE]
    # The failed IPv6 part is not an address without result; the IPv4 part stays usable.
    assert status_of(report, "DNS_008", "dns.addresses:example.com") is E.INSUFFICIENT_DATA


def test_f_historical_interface_errors_next_to_working_measurements(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, interface_statistics=statistics(
        make_result, link(1, "lo"), link(2, "eth0", rx=counters(errors=12), tx=counters(errors=3)),
    ))

    assert found(report) == [("LINK_001.2", Severity.INFO), ("LINK_002.2", Severity.INFO), DEFAULT_ROUTE]
    for finding in report.findings[:2]:
        assert "cumulative" in finding.description
        assert finding.target == "eth0"
    assert status_of(report, "NET_004", "ping.gateway") is E.NOT_MATCHED


def test_g_wildcard_bindings_without_firewall_knowledge(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, listening_sockets=sockets(
        make_result, ("tcp", "LISTEN", "0.0.0.0", "22"), ("tcp", "LISTEN", "[::]", "22"),
    ))

    assert found(report) == [("SEC_001.1", Severity.INFO), ("SEC_002.2", Severity.INFO), DEFAULT_ROUTE]
    for finding in report.findings[:2]:
        assert "firewall allows access" in finding.description
    assert "Whether it also accepts IPv4 connections depends on socket settings" in report.findings[1].description


def several_categories(make_result, make_ping):
    return {
        "interfaces": failed(make_result, "interfaces", "command_not_found", S.UNAVAILABLE),
        "pings": (make_ping("gateway"), no_reply(make_ping, "internet")),
        "dns_latency": latency(make_result, "NXDOMAIN", 0),
        "interface_statistics": statistics(make_result, link(2, "eth0", rx=counters(dropped=5))),
        "listening_sockets": sockets(make_result, ("udp", "UNCONN", "0.0.0.0", "68")),
    }


def test_h_several_categories_at_once(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, **several_categories(make_result, make_ping))

    assert found(report) == [
        ("SYS_004.2.command_not_found", Severity.INFO), ("NET_005.internet", Severity.WARNING),
        ("DNS_005.latency", Severity.INFO), ("LINK_003.1", Severity.INFO), ("SEC_001.1", Severity.INFO),
        DEFAULT_ROUTE,
    ]


def test_i_every_collection_fails(make_context, make_result, make_ping):
    report = analyse(
        make_context, make_result, make_ping,
        routing=failed(make_result, "routing", "command_execution_failed"),
        interfaces=failed(make_result, "interfaces", "command_not_found", S.UNAVAILABLE),
        listening_sockets=failed(make_result, "listening_sockets", "command_untrusted", S.UNAVAILABLE),
        dns_configuration=failed(make_result, "dns_configuration", "file_permission_denied"),
        interface_statistics=failed(make_result, "interface_statistics", "command_timeout", S.TIMEOUT),
        pings=(failed(make_result, "ping.gateway", "command_not_found", S.UNAVAILABLE),),
        dns_query=failed(make_result, "dns.query", "parsing_failed"),
        dns_latency=failed(make_result, "dns.latency", "command_timeout", S.TIMEOUT),
        dns_addresses=(failed(make_result, "dns.addresses:example.com", "command_not_found", S.UNAVAILABLE, "ipv4"),),
    )

    for finding in report.findings:
        assert finding.rule_id.startswith("SYS_")
    for rule_id, target in (
        ("NET_004", "ping.gateway"), ("DNS_001", "dns.query"), ("DNS_002", "dns.latency"),
        ("DNS_004", "dns_configuration"), ("DNS_008", "dns.addresses:example.com"),
        ("LINK_001", "interface_statistics"), ("SEC_001", "listening_sockets"),
    ):
        assert status_of(report, rule_id, target) is E.INSUFFICIENT_DATA


def test_j_optional_sources_missing_from_an_older_snapshot(make_context, make_result, make_ping):
    report = analyse(
        make_context, make_result, make_ping, dns_configuration=None, interface_statistics=None,
        pings=(no_reply(make_ping, "gateway"),),
    )

    assert found(report) == [("NET_004.gateway", Severity.WARNING), DEFAULT_ROUTE]
    assert status_of(report, "DNS_004", "dns_configuration") is E.NOT_APPLICABLE
    assert status_of(report, "LINK_001", "interface_statistics") is E.NOT_APPLICABLE


def test_k_usable_partial_results_are_still_analysed(make_context, make_result, make_ping):
    value = DnsConfiguration(
        resolv_conf_source="/run/systemd/resolve/stub-resolv.conf",
        nameservers=["192.0.2.53", "192.0.2.54", "192.0.2.55", "192.0.2.56"], search_domains=[],
    )
    partial = make_result("dns_configuration", S.PARTIAL, value, (("command_not_found", "resolver_servers"),))

    report = analyse(make_context, make_result, make_ping, dns_configuration=partial)

    assert found(report) == [
        ("SYS_004.4.command_not_found", Severity.INFO), ("SYS_006.4.partial", Severity.INFO),
        ("DNS_004.nameserver_limit", Severity.INFO),
        DEFAULT_ROUTE,
    ]


def test_l_same_snapshot_analysed_repeatedly(make_context, make_result, make_ping):
    values = healthy_sections(make_result, make_ping)
    values.update(several_categories(make_result, make_ping))
    snapshot = make_context(**values).snapshot

    first = analyze_snapshot(snapshot)
    second = analyze_snapshot(snapshot)
    third = analyze_snapshot(copy.deepcopy(snapshot))

    assert first == second == third
    assert len(first.findings) == 6


# --- 17: distributions and network environments --------------------------------------

DISTRIBUTIONS = (
    SystemInfo(operating_system="Linux", distribution_id="debian", distribution_version_id="13"),
    SystemInfo(operating_system="Linux", distribution_id="linuxmint", distribution_version_id="22.3",
               distribution_id_like=("ubuntu", "debian")),
    SystemInfo(operating_system="Linux", distribution_id="rhel", distribution_version_id="10.0",
               distribution_id_like=("centos", "fedora")),
    SystemInfo(operating_system="Linux", distribution_id="almalinux", distribution_version_id="9.6",
               distribution_id_like=("rhel", "centos", "fedora")),
)


def network_results(report):
    items = []
    for evaluation in report.evaluations:
        if evaluation.target != "system_info":
            items.append(evaluation)
    for finding in report.findings:
        if finding.target != "system_info":
            items.append(finding)
    return items


def test_results_do_not_depend_on_the_distribution(make_context, make_result, make_ping):
    results = []
    for info in DISTRIBUTIONS:
        report = analyse(
            make_context, make_result, make_ping, system_info=info, **several_categories(make_result, make_ping),
        )
        results.append(network_results(report))
    for result in results:
        assert result == results[0]


def test_ipv6_only_host_without_ipv4_route(make_context, make_result, make_ping):
    report = analyse(
        make_context, make_result, make_ping,
        routing=make_result("routing", S.COMPLETED, RoutingSnapshot(hostname="host", routes=[])),
        pings=(make_ping("localhost"), failed(make_result, "ping.gateway", "dependency_unavailable", S.UNAVAILABLE)),
        dns_addresses=(lookup(make_result, [], ["2001:db8::80"]),),
        listening_sockets=sockets(make_result, ("tcp", "LISTEN", "[2001:db8::10]", "443")),
    )

    # Only observations; nothing about an IPv4 fault or about reachability.
    assert found(report) == [
        ("DNS_008.1.ipv4", Severity.WARNING), ("SEC_003.1", Severity.INFO), ("ROUTE_002.ipv4", Severity.INFO),
    ]
    assert status_of(report, "NET_004", "ping.gateway") is E.INSUFFICIENT_DATA


def test_several_interfaces_keep_their_own_counters(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, interface_statistics=statistics(
        make_result, link(1, "lo"), link(2, "eth0", tx=counters(dropped=2**64 - 1)), link(3, "wg0", rx=counters(errors=1)),
    ))

    assert found(report) == [("LINK_001.3", Severity.INFO), ("LINK_004.2", Severity.INFO), DEFAULT_ROUTE]
    assert report.findings[0].target == "wg0"
    assert report.findings[1].target == "eth0"
    assert str(2**64 - 1) in report.findings[1].description


@pytest.mark.parametrize("status", ["NXDOMAIN", "SERVFAIL", "REFUSED"])
def test_dns_response_status_is_reported_once_by_its_own_rule(make_context, make_result, make_ping, status):
    report = analyse(make_context, make_result, make_ping, dns_latency=latency(make_result, status, 0))

    rule_ids = []
    for finding in report.findings:
        rule_ids.append(finding.rule_id)
    expected = {"NXDOMAIN": "DNS_005", "SERVFAIL": "DNS_006", "REFUSED": "DNS_007"}
    assert rule_ids == [expected[status], "ROUTE_001"]


def test_partial_loss_and_icmp_errors_are_informational(make_context, make_result, make_ping):
    lossy = make_ping("internet", received=2, loss=33.3, icmp_errors=1, loss_status=PacketLossStatus.PARTIAL_LOSS)

    report = analyse(make_context, make_result, make_ping, expected_conclusions=("CORR_004.internet",),
                     pings=(make_ping("gateway"), lossy))

    # Tech Lead review: three Echo Requests and an unknown error type are weak evidence.
    assert found(report) == [("NET_006.internet", Severity.INFO), ("NET_009.internet", Severity.INFO), DEFAULT_ROUTE]
