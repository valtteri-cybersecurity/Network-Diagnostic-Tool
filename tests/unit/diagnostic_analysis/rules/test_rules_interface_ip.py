"""Interface and address rule outcomes through the production analysis engine."""

import pytest

from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Evidence, Severity
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
)
from network_diagnostic.snapshot.status import CollectionStatus

E = EvaluationStatus
S = CollectionStatus
LINK = "interface_statistics"
ADDRESSES = "local_addresses"
LINK_RULES = ("IFACE_001", "IFACE_002", "IFACE_003")
ADDRESS_RULES = ("IP_001", "IP_002", "IP_003", "IP_004")


def link(index, name, admin=True, lower=True, state="UP", invalid=0):
    return InterfaceStatistics(
        interface_index=index, interface_name=name, administrative_up=admin, lower_up=lower,
        operational_state=state, invalid_field_count=invalid,
    )


def ip(family, address, prefix, scope=None, flags=()):
    return LocalAddress(family, address, prefix, scope, flags)


def addresses(index, name, *items, rejected=0, unrecognized=0):
    return InterfaceAddresses(index, name, list(items), rejected, unrecognized)


def link_result(make_result, *interfaces, rejected=0, invalid_fields=False):
    issues = []
    if rejected:
        issues.append(("parsing_failed", "interfaces"))
    if invalid_fields:
        issues.append(("parsing_failed", "fields"))
    status = S.COMPLETED
    if issues:
        status = S.PARTIAL
    return make_result(LINK, status, InterfaceStatisticsReport(list(interfaces), rejected), tuple(issues))


def address_result(make_result, *interfaces):
    issues = ()
    status = S.COMPLETED
    for interface in interfaces:
        if interface.rejected_address_count:
            issues = (("parsing_failed", "addresses"),)
            status = S.PARTIAL
            break
    return make_result(ADDRESSES, status, LocalIpConfiguration(list(interfaces)), issues)


def evaluation(report, rule_id, target):
    for item in report.evaluations:
        if (item.rule_id, item.target) == (rule_id, target):
            return item
    raise AssertionError((rule_id, target))


def phase_findings(report):
    items = []
    for item in report.findings:
        if item.rule_id in LINK_RULES + ADDRESS_RULES:
            items.append(item)
    return items


@pytest.mark.parametrize("admin, lower, state, link_status, consistency_status", [
    (True, True, "UP", E.NOT_MATCHED, E.NOT_MATCHED),
    (False, False, "DOWN", E.NOT_MATCHED, E.NOT_MATCHED),
    (False, True, "DOWN", E.NOT_MATCHED, E.NOT_MATCHED),
    (True, False, "DOWN", E.MATCHED, E.NOT_MATCHED),
    (True, False, "LOWERLAYERDOWN", E.MATCHED, E.NOT_MATCHED),
    (True, True, "DOWN", E.NOT_MATCHED, E.NOT_MATCHED),
    (False, True, "UP", E.NOT_MATCHED, E.MATCHED),
    (True, True, "DORMANT", E.NOT_MATCHED, E.NOT_MATCHED),
    (True, False, "UNKNOWN", E.NOT_MATCHED, E.NOT_MATCHED),
    (True, True, "TESTING", E.NOT_MATCHED, E.NOT_MATCHED),
    (True, False, "NOTPRESENT", E.NOT_MATCHED, E.NOT_MATCHED),
    (True, False, "FUTURE_STATE", E.INSUFFICIENT_DATA, E.INSUFFICIENT_DATA),
    (True, False, None, E.INSUFFICIENT_DATA, E.INSUFFICIENT_DATA),
    (None, None, "UP", E.INSUFFICIENT_DATA, E.INSUFFICIENT_DATA),
])
def test_link_flags_and_operstate_are_evaluated_independently_of_network_intent(
    make_context, make_result, admin, lower, state, link_status, consistency_status,
):
    section = link_result(make_result, link(3, "veth0", admin, lower, state))
    report = analyze_snapshot(make_context(interface_statistics=section).snapshot)

    assert evaluation(report, "IFACE_001", "veth0").status is link_status
    assert evaluation(report, "IFACE_002", "veth0").status is consistency_status
    items = phase_findings(report)
    if E.MATCHED in (link_status, consistency_status):
        assert len(items) == 1
        finding = items[0]
        assert finding.severity is Severity.INFO
        assert finding.category == "interfaces"
        assert finding.finding_id == finding.rule_id + ".3"
        assert finding.evidence == (
            Evidence(LINK, "administrative_up", admin, "veth0"),
            Evidence(LINK, "lower_up", lower, "veth0"),
            Evidence(LINK, "operational_state", state, "veth0"),
        )
    else:
        assert items == []


@pytest.mark.parametrize("admin, lower, state, invalid, outcome", [
    (True, True, "UNKNOWN", 0, E.NOT_MATCHED),
    (False, False, "DOWN", 0, E.MATCHED),
    (None, None, "UNKNOWN", 1, E.INSUFFICIENT_DATA),
])
def test_administrative_loopback_state_has_its_own_observation(
    make_context, make_result, admin, lower, state, invalid, outcome,
):
    section = link_result(
        make_result, link(7, "eth0"), link(19, "lo", admin, lower, state, invalid), invalid_fields=bool(invalid),
    )
    report = analyze_snapshot(make_context(interface_statistics=section).snapshot)

    assert evaluation(report, "IFACE_003", "lo").status is outcome
    if outcome is E.MATCHED:
        finding, = phase_findings(report)
        assert finding.finding_id == "IFACE_003.19"
        assert finding.evidence[0] == Evidence(LINK, "administrative_up", False, "lo")
    else:
        assert phase_findings(report) == []


@pytest.mark.parametrize("rejected, loopback_status", [(0, E.NOT_APPLICABLE), (1, E.INSUFFICIENT_DATA)])
def test_absence_of_conventional_loopback_name_uses_link_list_completeness(
    make_context, make_result, rejected, loopback_status,
):
    section = link_result(make_result, link(3, "custom_loopback"), rejected=rejected)
    report = analyze_snapshot(make_context(interface_statistics=section).snapshot)

    assert evaluation(report, "IFACE_003", "lo").status is loopback_status
    assert evaluation(report, "IFACE_001", "custom_loopback").status is E.NOT_MATCHED
    assert phase_findings(report) == []


@pytest.mark.parametrize("status, code, outcome", [
    (None, None, E.NOT_APPLICABLE),
    (S.NOT_COLLECTED, "not_requested", E.NOT_APPLICABLE),
    (S.UNSUPPORTED, "unsupported_platform", E.NOT_APPLICABLE),
    (S.UNAVAILABLE, "command_not_found", E.INSUFFICIENT_DATA),
    (S.FAILED, "parsing_failed", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "command_timeout", E.INSUFFICIENT_DATA),
])
def test_unusable_sections_have_no_network_findings(make_context, make_result, status, code, outcome):
    link_section = None
    address_section = None
    if status is not None:
        link_section = make_result(LINK, status, issues=((code, None),))
        address_section = make_result(ADDRESSES, status, issues=((code, None),))
    report = analyze_snapshot(make_context(interface_statistics=link_section, local_addresses=address_section).snapshot)

    for rule_id in LINK_RULES:
        assert evaluation(report, rule_id, LINK).status is outcome
    for rule_id in ADDRESS_RULES:
        assert evaluation(report, rule_id, ADDRESSES).status is outcome
    assert phase_findings(report) == []


def test_completed_empty_interface_lists_are_observations(make_context, make_result):
    report = analyze_snapshot(make_context(
        interface_statistics=link_result(make_result),
        local_addresses=address_result(make_result),
    ).snapshot)

    assert evaluation(report, "IFACE_003", "lo").reason == "No interface named lo was reported."
    for rule_id in LINK_RULES[:2]:
        assert evaluation(report, rule_id, LINK).reason == "This section reports no interfaces."
    for rule_id in ADDRESS_RULES:
        assert evaluation(report, rule_id, ADDRESSES).reason == "This section reports no interfaces."
    assert phase_findings(report) == []


def test_duplicate_names_with_distinct_indexes_do_not_merge_evidence(make_context, make_result):
    report = analyze_snapshot(make_context(
        interface_statistics=link_result(
            make_result, link(4, "veth0"), link(5, "veth0", lower=False, state="DOWN"),
        ),
        local_addresses=address_result(
            make_result, addresses(4, "veth0"), addresses(5, "veth0", ip(6, "fe80::1", 64, "link")),
        ),
    ).snapshot)

    for rule_ids, section in ((LINK_RULES, LINK), (ADDRESS_RULES, ADDRESSES)):
        for rule_id in rule_ids:
            item = evaluation(report, rule_id, section)
            assert item.status is E.INSUFFICIENT_DATA
            assert "duplicate interface names" in item.reason
    assert phase_findings(report) == []


@pytest.mark.parametrize("ipv4, ipv6, v4_reason, v6_reason", [
    (True, False, "Addresses were reported", "no IPv6 addresses"),
    (False, True, "no IPv4 addresses", "Addresses were reported"),
    (True, True, "Addresses were reported", "Addresses were reported"),
    (False, False, "no IPv4 addresses", "no IPv6 addresses"),
])
def test_single_family_dual_stack_and_unaddressed_interfaces(
    make_context, make_result, ipv4, ipv6, v4_reason, v6_reason,
):
    interface = addresses(4, "eth0", unrecognized=1)
    if ipv4:
        interface.addresses.append(ip(4, "192.0.2.4", 24, "global"))
    if ipv6:
        interface.addresses.append(ip(6, "2001:db8::4", 64, "global"))
    report = analyze_snapshot(make_context(local_addresses=address_result(make_result, interface)).snapshot)

    for rule_id, reason in (("IP_001", v4_reason), ("IP_002", v6_reason)):
        item = evaluation(report, rule_id, "eth0")
        assert item.status is E.NOT_MATCHED
        assert reason in item.reason
    assert phase_findings(report) == []


def test_loopback_ranges_are_observed_per_family_without_an_icmp_finding(make_context, make_result, make_ping):
    section = address_result(make_result, addresses(
        1, "lo", ip(4, "127.8.9.10", 8, "host"), ip(6, "0:0:0:0:0:0:0:1", 128, "host"),
    ))
    report = analyze_snapshot(make_context(local_addresses=section, pings=(make_ping("localhost"),)).snapshot)

    for rule_id in ("IP_001", "IP_002"):
        item = evaluation(report, rule_id, "lo")
        assert item.status is E.NOT_MATCHED
        assert "loopback address was reported" in item.reason
    assert evaluation(report, "NET_001", "ping.localhost").status is E.NOT_MATCHED
    default_route, interface_gap = report.findings
    assert default_route.finding_id == "ROUTE_001.ipv4"
    assert interface_gap.finding_id == "ROUTE_005.ipv4"


def test_ipv4_mapped_ipv6_values_stay_in_the_ipv6_family(make_context, make_result):
    section = address_result(make_result, addresses(
        5, "veth0", ip(6, "::ffff:127.0.0.1", 128, "global"), ip(6, "::ffff:169.254.1.1", 128, "global"),
    ))
    report = analyze_snapshot(make_context(local_addresses=section).snapshot)

    assert "no IPv4 addresses" in evaluation(report, "IP_001", "veth0").reason
    assert "Addresses were reported" in evaluation(report, "IP_002", "veth0").reason
    assert phase_findings(report) == []


def test_link_local_uses_the_address_and_preserves_input_evidence(make_context, make_result):
    section = address_result(make_result, addresses(
        4, "veth0", ip(4, "192.0.2.4", 24, "global"), ip(4, "169.254.7.8", 16, "link"),
        ip(4, "169.254.7.8", 16, "link"), ip(4, "127.0.0.2", 8, "host"),
        ip(6, "fe80::a%veth0", 64, "link"), ip(6, "fe80::b", 64, "link"),
    ))
    report = analyze_snapshot(make_context(local_addresses=section).snapshot)

    finding_v4, finding_v6 = phase_findings(report)
    assert (finding_v4.finding_id, finding_v6.finding_id) == ("IP_001.4", "IP_002.4")
    assert finding_v4.evidence == (Evidence(ADDRESSES, "ipv4.link_address", "169.254.7.8/16", "veth0"),)
    assert finding_v6.evidence == (Evidence(ADDRESSES, "ipv6.link_address", "fe80::a%veth0/64", "veth0"),)
    assert "loopback address was reported" in evaluation(report, "IP_001", "veth0").reason


@pytest.mark.parametrize("flag", ["tentative", "dadfailed", "deprecated"])
def test_ipv6_state_flags_stay_attached_to_the_matching_address(make_context, make_result, flag):
    section = address_result(make_result, addresses(
        4, "eth0", ip(6, "2001:db8::1", 64, "global", ("temporary",)),
        ip(6, "2001:db8::2", 64, "global", ("dynamic", flag)),
    ))
    report = analyze_snapshot(make_context(local_addresses=section).snapshot)

    finding, = phase_findings(report)
    assert finding.finding_id == "IP_003.4"
    assert finding.evidence == (
        Evidence(ADDRESSES, "ipv6.global_address", "2001:db8::2/64", "eth0"),
        Evidence(ADDRESSES, "ipv6.address_flag.dynamic", "2001:db8::2/64", "eth0"),
        Evidence(ADDRESSES, "ipv6.address_flag." + flag, "2001:db8::2/64", "eth0"),
    )


@pytest.mark.parametrize("address, scope, expected", [
    (ip(6, "fe80::9", 64), "global", E.MATCHED),
    (ip(6, "::1", 128), "global", E.MATCHED),
    (ip(4, "127.0.0.8", 8), "global", E.MATCHED),
    (ip(4, "169.254.1.9", 16), "global", E.MATCHED),
    (ip(6, "fe80::9", 64), "link", E.NOT_MATCHED),
    (ip(6, "::1", 128), "host", E.NOT_MATCHED),
    (ip(6, "fe80::9", 64), None, E.INSUFFICIENT_DATA),
    (ip(4, "192.0.2.9", 24), None, E.NOT_MATCHED),
])
def test_special_scope_comparison_uses_the_same_address_record(make_context, make_result, address, scope, expected):
    item = ip(address.family, address.address, address.prefix_length, scope)
    section = address_result(make_result, addresses(4, "eth0", item))
    report = analyze_snapshot(make_context(local_addresses=section).snapshot)

    assert evaluation(report, "IP_004", "eth0").status is expected
    for finding in phase_findings(report):
        if finding.rule_id == "IP_004":
            assert finding.severity is Severity.INFO
            assert finding.evidence == (Evidence(
                ADDRESSES, "ipv" + str(item.family) + ".global_address",
                item.address + "/" + str(item.prefix_length), "eth0",
            ),)


def test_partial_address_rows_keep_positive_evidence_but_do_not_establish_absence(make_context, make_result):
    section = address_result(
        make_result,
        addresses(5, "veth0", ip(6, "fe80::1", 64, "link"), rejected=1),
        addresses(2, "eth0", ip(4, "192.0.2.7", 24, "global")),
    )
    report = analyze_snapshot(make_context(local_addresses=section).snapshot)

    assert evaluation(report, "IP_002", "veth0").status is E.MATCHED
    assert evaluation(report, "IP_001", "veth0").status is E.INSUFFICIENT_DATA
    assert evaluation(report, "IP_004", "veth0").status is E.INSUFFICIENT_DATA
    assert evaluation(report, "IP_002", "eth0").status is E.NOT_MATCHED
    assert "no IPv6 addresses" in evaluation(report, "IP_002", "eth0").reason
    assert evaluation(report, "SYS_006", ADDRESSES).status is E.MATCHED
    finding, = phase_findings(report)
    assert finding.finding_id == "IP_002.5"
