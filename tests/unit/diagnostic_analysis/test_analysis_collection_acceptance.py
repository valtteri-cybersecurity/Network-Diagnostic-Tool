"""Acceptance of System & Collection Analysis through analyze_snapshot (phase 16.1).

Synthetic, validated snapshots go through the whole chain: context, evidence,
engine, SYS_001 to SYS_006, NET_004 and the report builder. No command runs.
"""

import copy

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Severity
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostic_analysis.rules import RULESET_VERSION
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult, DnsConfiguration
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
)
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
NOT_HEALTHY = "An absence of findings does not mean that the network is healthy or secure."


def no_reply(make_ping):
    return make_ping("gateway", received=0, loss=100.0, reachable=False, loss_status=PacketLossStatus.TOTAL_LOSS)


def full_sections(make_result, make_ping):
    """Every operation requested and COMPLETED, with a time budget that did not run out."""
    addresses = LocalIpConfiguration(interfaces=[InterfaceAddresses(
        interface_index=2, interface_name="eth0",
        addresses=[LocalAddress(family=4, address="192.0.2.10", prefix_length=24, scope="global")],
    )])
    statistics = InterfaceStatisticsReport(interfaces=[InterfaceStatistics(
        interface_index=2, interface_name="eth0", operational_state="UP", administrative_up=True, lower_up=True,
    )])
    dns_configuration = DnsConfiguration(
        resolv_conf_source="/etc/resolv.conf", nameservers=["192.0.2.53"], search_domains=[],
    )
    return {
        "time_budget_seconds": 60.0,
        "local_addresses": make_result("local_addresses", S.COMPLETED, addresses),
        "dns_configuration": make_result("dns_configuration", S.COMPLETED, dns_configuration),
        "interface_statistics": make_result("interface_statistics", S.COMPLETED, statistics),
        "pings": (make_ping("localhost"), make_ping("gateway"), make_ping("internet")),
    }


def analyse(make_context, make_result, make_ping, **changes):
    values = full_sections(make_result, make_ping)
    values.update(changes)
    snapshot = make_context(**values).snapshot
    original = copy.deepcopy(snapshot)
    report = analyze_snapshot(snapshot)
    assert snapshot == original
    assert report.ruleset_version == RULESET_VERSION
    assert report.conclusions == ()
    assert NOT_HEALTHY in report.limitations
    for finding in report.findings:
        assert finding.severity is not Severity.CRITICAL
        if finding.rule_id.startswith("SYS_"):
            assert finding.category == "collection"
    return report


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


# --- 25 A-J --------------------------------------------------------------------------


def test_a_every_requested_operation_succeeds(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping)

    assert found(report) == [("ROUTE_001.ipv4", Severity.INFO)]
    assert status_of(report, "SYS_005", None) is E.NOT_MATCHED
    assert status_of(report, "SYS_006", "local_addresses") is E.NOT_MATCHED
    assert status_of(report, "NET_004", "ping.gateway") is E.NOT_MATCHED


def test_b_one_diagnostic_tool_is_missing(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, listening_sockets=failed(
        make_result, "listening_sockets", "command_not_found", S.UNAVAILABLE,
    ))

    assert found(report) == [("SYS_004.3.command_not_found", Severity.ERROR), ("ROUTE_001.ipv4", Severity.INFO)]


def test_c_one_command_is_rejected_by_the_trust_check(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, dns_latency=failed(
        make_result, "dns.latency", "command_untrusted", S.UNAVAILABLE,
    ))

    assert found(report) == [("SYS_002.11.command_untrusted", Severity.ERROR), ("ROUTE_001.ipv4", Severity.INFO)]
    assert "tampered" in report.findings[0].description


def test_d_permissions_of_one_operation_are_not_enough(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, dns_configuration=failed(
        make_result, "dns_configuration", "file_permission_denied",
    ))

    assert found(report) == [("SYS_003.5.file_permission_denied", Severity.ERROR), ("ROUTE_001.ipv4", Severity.INFO)]


def test_e_time_budget_runs_out_after_several_successful_operations(make_context, make_result, make_ping):
    report = analyse(
        make_context, make_result, make_ping, time_budget_exhausted=True,
        pings=(
            make_ping("localhost"), make_ping("gateway"),
            failed(make_result, "ping.internet", "time_budget_interrupted", S.TIMEOUT),
        ),
        dns_query=failed(make_result, "dns.query", "time_budget_exhausted", S.NOT_COLLECTED),
        dns_latency=failed(make_result, "dns.latency", "time_budget_exhausted", S.NOT_COLLECTED),
    )

    assert found(report) == [("SYS_005.snapshot", Severity.WARNING), ("ROUTE_001.ipv4", Severity.INFO)]
    assert "Parts stopped while running: 1. Parts not started: 2." in report.findings[0].description
    assert status_of(report, "NET_004", "ping.gateway") is E.NOT_MATCHED
    assert status_of(report, "SYS_001", "ping.gateway") is E.NOT_MATCHED
    for target in ("ping.internet", "dns.query", "dns.latency"):
        assert status_of(report, "SYS_001", target) is E.INSUFFICIENT_DATA


def test_f_ipv4_lookup_succeeds_and_ipv6_lookup_fails(make_context, make_result, make_ping):
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.FAILED, ipv4_addresses=["192.0.2.80"],
        ipv4=AddressFamilyResult(family=4, execution_status=ExecutionStatus.COMPLETED, addresses=["192.0.2.80"]),
        ipv6=AddressFamilyResult(family=6, execution_status=ExecutionStatus.FAILED, error_code="parsing_failed"),
    )
    lookup = make_result("dns.addresses:example.com", S.PARTIAL, value, (("parsing_failed", "ipv6"),))

    report = analyse(make_context, make_result, make_ping, dns_addresses=(lookup,))

    assert found(report) == [
        ("SYS_001.12.parsing_failed", Severity.WARNING), ("SYS_006.12.partial", Severity.INFO),
        ("ROUTE_001.ipv4", Severity.INFO),
    ]
    assert "incomplete or unavailable: ipv6." in report.findings[1].description


def test_g_one_operation_with_several_distinct_failures(make_context, make_result, make_ping):
    lookup = make_result("dns.addresses:example.com", S.FAILED, issues=(
        ("command_permission_denied", "ipv4"), ("command_timeout", "ipv6"),
    ))

    report = analyse(make_context, make_result, make_ping, dns_addresses=(lookup,))

    assert found(report) == [
        ("SYS_001.12.command_timeout", Severity.ERROR), ("SYS_003.12.command_permission_denied", Severity.ERROR),
        ("ROUTE_001.ipv4", Severity.INFO),
    ]


def test_h_gateway_does_not_answer_and_everything_else_succeeds(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, pings=(make_ping("localhost"), no_reply(make_ping)))

    assert found(report) == [("NET_004.gateway", Severity.WARNING), ("ROUTE_001.ipv4", Severity.INFO)]


def test_i_every_requested_operation_fails(make_context, make_result, make_ping):
    report = analyse(
        make_context, make_result, make_ping,
        routing=failed(make_result, "routing", "command_execution_failed"),
        interfaces=failed(make_result, "interfaces", "command_not_found", S.UNAVAILABLE),
        listening_sockets=failed(make_result, "listening_sockets", "command_untrusted", S.UNAVAILABLE),
        local_addresses=failed(make_result, "local_addresses", "command_permission_denied"),
        dns_configuration=failed(make_result, "dns_configuration", "file_missing", S.UNAVAILABLE),
        interface_statistics=failed(make_result, "interface_statistics", "command_timeout", S.TIMEOUT),
        pings=(failed(make_result, "ping.gateway", "command_not_found", S.UNAVAILABLE),),
        dns_query=failed(make_result, "dns.query", "parsing_failed"),
        dns_latency=failed(make_result, "dns.latency", "dns_no_response"),
    )

    assert found(report) == [
        ("SYS_001.1.command_execution_failed", Severity.ERROR), ("SYS_001.5.file_missing", Severity.INFO),
        ("SYS_001.6.command_timeout", Severity.ERROR), ("SYS_001.8.parsing_failed", Severity.ERROR),
        ("SYS_002.3.command_untrusted", Severity.ERROR), ("SYS_003.4.command_permission_denied", Severity.ERROR),
        ("SYS_004.2.command_not_found", Severity.INFO), ("SYS_004.7.command_not_found", Severity.ERROR),
        # dns_no_response is a DNS observation of its own (phase 16.5).
        ("DNS_002.latency", Severity.WARNING),
    ]
    assert status_of(report, "NET_004", "ping.gateway") is E.INSUFFICIENT_DATA
    # dns_no_response is a measurement outcome, not a collection failure.
    for rule_id in ("SYS_001", "SYS_002", "SYS_003", "SYS_004"):
        assert status_of(report, rule_id, "dns.latency") is E.NOT_MATCHED
    assert (
        "Diagnostic operations without usable data: 9. Their observations could not be analysed, "
        "and missing data is not evidence of a network fault."
    ) in report.limitations


def optional_sources_missing(make_result, make_ping):
    resolver = DnsConfiguration(
        resolv_conf_source="/run/systemd/resolve/stub-resolv.conf", nameservers=["127.0.0.53"], search_domains=[],
    )
    return {
        "interfaces": failed(make_result, "interfaces", "command_not_found", S.UNAVAILABLE),
        "dns_configuration": make_result(
            "dns_configuration", S.PARTIAL, resolver, (("command_not_found", "resolver_servers"),),
        ),
        "pings": (make_ping("localhost"), no_reply(make_ping)),
    }


def test_j_optional_sources_missing_next_to_usable_observations(make_context, make_result, make_ping):
    report = analyse(make_context, make_result, make_ping, **optional_sources_missing(make_result, make_ping))

    assert found(report) == [
        ("SYS_004.2.command_not_found", Severity.INFO), ("SYS_004.5.command_not_found", Severity.INFO),
        ("SYS_006.5.partial", Severity.INFO), ("NET_004.gateway", Severity.WARNING),
        ("ROUTE_001.ipv4", Severity.INFO),
    ]
    for finding in report.findings[:2]:
        assert finding.description.endswith("The tool is optional, and its absence is not a network fault.")


# --- 22: NET_004 regressions ---------------------------------------------------------


@pytest.mark.parametrize(("status", "code", "owner", "net_status"), [
    (S.UNAVAILABLE, "command_not_found", "SYS_004.4.command_not_found", E.INSUFFICIENT_DATA),
    (S.UNAVAILABLE, "command_untrusted", "SYS_002.4.command_untrusted", E.INSUFFICIENT_DATA),
    (S.FAILED, "command_permission_denied", "SYS_003.4.command_permission_denied", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "command_timeout", "SYS_001.4.command_timeout", E.INSUFFICIENT_DATA),
    (S.NOT_COLLECTED, "time_budget_exhausted", "SYS_005.snapshot", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "time_budget_interrupted", "SYS_005.snapshot", E.INSUFFICIENT_DATA),
    (S.NOT_COLLECTED, "not_requested", None, E.NOT_APPLICABLE),
])
def test_technical_gateway_ping_failure_is_never_a_no_response_finding(
    make_context, make_result, status, code, owner, net_status,
):
    snapshot = make_context(
        time_budget_seconds=30.0, time_budget_exhausted=code.startswith("time_budget"),
        pings=(failed(make_result, "ping.gateway", code, status),),
    ).snapshot

    report = analyze_snapshot(snapshot)

    ids = []
    for finding in report.findings:
        ids.append(finding.finding_id)
    expected = []
    if owner is not None:
        expected.append(owner)
    expected.append("ROUTE_001.ipv4")
    assert ids == expected
    assert status_of(report, "NET_004", "ping.gateway") is net_status


def test_failures_of_other_operations_do_not_stop_the_gateway_analysis(make_context, make_result, make_ping):
    report = analyse(
        make_context, make_result, make_ping,
        routing=failed(make_result, "routing", "parsing_failed"),
        dns_query=failed(make_result, "dns.query", "command_untrusted", S.UNAVAILABLE),
        pings=(no_reply(make_ping), failed(make_result, "ping.internet", "command_permission_denied")),
    )

    assert status_of(report, "NET_004", "ping.gateway") is E.MATCHED
    assert found(report)[-1] == ("NET_004.gateway", Severity.WARNING)


# --- 26: distribution independence ---------------------------------------------------

DISTRIBUTIONS = (
    SystemInfo(operating_system="Linux", distribution_id="debian", distribution_version_id="12"),
    SystemInfo(operating_system="Linux", distribution_id="ubuntu", distribution_version_id="24.04",
               distribution_id_like=("debian",)),
    SystemInfo(operating_system="Linux", distribution_id="rhel", distribution_version_id="9.6",
               distribution_id_like=("fedora",)),
    SystemInfo(operating_system="Linux", distribution_id="rocky", distribution_version_id="10.0",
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


@pytest.mark.parametrize("scenario", ["optional_sources", "permission_and_trust"])
def test_classification_does_not_depend_on_the_distribution(make_context, make_result, make_ping, scenario):
    changes = optional_sources_missing(make_result, make_ping)
    if scenario == "permission_and_trust":
        changes = {
            "listening_sockets": failed(make_result, "listening_sockets", "command_untrusted", S.UNAVAILABLE),
            "dns_configuration": failed(make_result, "dns_configuration", "file_permission_denied"),
        }
    results = []
    for info in DISTRIBUTIONS:
        report = analyse(make_context, make_result, make_ping, system_info=info, **changes)
        results.append(network_results(report))
        assert status_of(report, "SYS_001", "system_info") is E.NOT_MATCHED
    for result in results:
        assert result == results[0]
