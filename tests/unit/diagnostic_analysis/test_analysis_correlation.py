"""Correlation through validated snapshots and the public analysis pipeline."""

import copy
import json
from dataclasses import asdict, replace
from enum import Enum

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.engine import RuleDefinition, execute_rules
from network_diagnostic.diagnostic_analysis.evidence import snapshot_evidence
from network_diagnostic.diagnostic_analysis.models import (
    CorrelationDecision, CorrelationEvaluation, CorrelationReasonCode, EvaluationStatus, Evidence, EvidenceStrength,
    RuleResult,
)
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot, build_analysis_report
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_LIMITATIONS, RULESET_VERSION
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult, DnsLatencyResult, DnsQueryResult
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
DEFAULT = "default via 192.0.2.1 dev eth0"


def link(index, name, admin, lower=False, state="DOWN"):
    return InterfaceStatistics(
        interface_index=index, interface_name=name, administrative_up=admin, lower_up=lower, operational_state=state,
    )


def links(make_result, *interfaces, rejected=0):
    value = InterfaceStatisticsReport(interfaces=list(interfaces), rejected_interface_count=rejected)
    if rejected:
        return make_result("interface_statistics", S.PARTIAL, value, (("parsing_failed", "interfaces"),))
    return make_result("interface_statistics", S.COMPLETED, value)


def addresses(make_result, *interfaces):
    return make_result("local_addresses", S.COMPLETED, LocalIpConfiguration(interfaces=list(interfaces)))


def route(make_result, rows, interface="eth0", gateway="192.0.2.1", issues=()):
    value = RoutingSnapshot(routes=list(rows), interface=interface, gateway=gateway)
    if issues:
        return make_result("routing", S.PARTIAL, value, issues)
    return make_result("routing", S.COMPLETED, value)


def loopback_address(index=1, name="lo", family=4, address="127.0.0.1"):
    prefix = 8
    if family == 6:
        prefix = 128
    return InterfaceAddresses(index, name, [LocalAddress(family, address, prefix, "host")])


def silent(make_ping, target, address_family=None):
    return make_ping(target, received=0, loss=100.0, reachable=False, loss_status=PacketLossStatus.TOTAL_LOSS,
                     address_family=address_family)


def lossy(make_ping, target, errors=1):
    return make_ping(target, sent=3, received=2, loss=33.33, icmp_errors=errors, loss_status=PacketLossStatus.PARTIAL_LOSS)


def query(make_result, name="example.com", resolved=False):
    address = None
    if resolved:
        address = "192.0.2.20"
    value = DnsQueryResult(
        hostname=name, execution_status=ExecutionStatus.COMPLETED, resolved=resolved, ip_address=address,
    )
    return make_result("dns.query", S.COMPLETED, value, target=name)


def dig(make_result, response, name="example.com", resolved=False, answer_count=0):
    if response == "dns_no_response":
        return make_result("dns.latency", S.FAILED, issues=((response, None),), target=name)
    value = DnsLatencyResult(
        hostname=name, execution_status=ExecutionStatus.COMPLETED, dns_status=response,
        resolved=resolved, answer_count=answer_count,
    )
    return make_result("dns.latency", S.COMPLETED, value, target=name)


def dns_lookup(make_result, name, ipv4, ipv6, partial=False):
    family4 = AddressFamilyResult(4, ExecutionStatus.COMPLETED, addresses=list(ipv4))
    family6 = AddressFamilyResult(6, ExecutionStatus.COMPLETED, addresses=list(ipv6))
    execution = ExecutionStatus.COMPLETED
    status = S.COMPLETED
    issues = ()
    if partial:
        family6 = AddressFamilyResult(6, ExecutionStatus.FAILED, error_code="command_timeout")
        execution = ExecutionStatus.FAILED
        status = S.PARTIAL
        issues = (("command_timeout", "ipv6"),)
    value = DnsAddressResult(
        hostname=name, execution_status=execution, ipv4_addresses=list(ipv4), ipv6_addresses=list(ipv6),
        ipv4=family4, ipv6=family6,
    )
    return make_result("dns.addresses:" + name, status, value, issues)


def report_for(context):
    original = copy.deepcopy(context.snapshot)
    execution = execute_rules(context, ANALYSIS_RULES)
    prior = copy.deepcopy(execution)
    report = analyze_snapshot(context.snapshot)

    assert context.snapshot == original
    assert execution == prior
    assert report == analyze_snapshot(original)
    assert report.findings == execution.findings
    assert report.evaluations == execution.evaluations
    known = set(snapshot_evidence(context))
    findings = {}
    for finding in report.findings:
        findings[finding.finding_id] = finding
    seen = set()
    for conclusion in report.conclusions:
        assert conclusion.conclusion_id not in seen
        seen.add(conclusion.conclusion_id)
        assert len(conclusion.supporting_findings) == 2
        assert conclusion.evidence_strength is EvidenceStrength.SUPPORTED
        assert conclusion.contradicting_findings == ()
        assert conclusion.possible_causes == ()
        for text in (conclusion.description, *conclusion.limitations):
            assert text.isascii()
        for reference in conclusion.supporting_findings:
            for item in findings[reference].evidence:
                assert item in known
    return report


def was_withheld(report, rule):
    for limitation in report.limitations:
        if limitation.startswith(rule + " was withheld"):
            return True
    return False


@pytest.mark.parametrize("ifname, rows, summary_interface, gateway, issues, expected, withheld", [
    ("eth0", (DEFAULT,), "eth0", "192.0.2.1", (), True, False),
    ("eth1", (DEFAULT,), "eth0", "192.0.2.1", (), False, False),
    ("eth0", (DEFAULT, "default dev eth1"), "eth0", "192.0.2.1", (), False, True),
    ("eth0", (DEFAULT, "default nhid 3"), "eth0", "192.0.2.1", (), False, True),
    ("eth0", (DEFAULT + " dead",), "eth0", "192.0.2.1", (), False, True),
    ("eth0", (DEFAULT,), "eth1", "192.0.2.1", (), False, True),
    ("eth0", (DEFAULT,), "eth0", None, (("parsing_failed", "gateway"),), False, True),
    ("eth0", (), None, None, (), False, False),
])
def test_route_link_requires_matching_interface_and_consistent_route_summary(
    make_context, make_result, ifname, rows, summary_interface, gateway, issues, expected, withheld,
):
    context = make_context(
        routing=route(make_result, rows, summary_interface, gateway, issues),
        interface_statistics=links(make_result, link(2, ifname, True)),
    )
    report = report_for(context)

    assert was_withheld(report, "CORR_001") is withheld
    if expected:
        conclusion, = report.conclusions
        assert conclusion.conclusion_id == "CORR_001.ipv4"
        assert conclusion.supporting_findings == ("ROUTE_001.ipv4", "IFACE_001.2")
    else:
        assert report.conclusions == ()


def test_route_link_retains_independent_inventory_conflict(make_context, make_result):
    report = report_for(make_context(
        interface_statistics=links(make_result, link(2, "eth0", True)),
        local_addresses=addresses(make_result, loopback_address()),
    ))

    assert report.conclusions == ()
    assert was_withheld(report, "CORR_001")
    assert report.findings[-1].finding_id == "ROUTE_005.ipv4"


@pytest.mark.parametrize("mode, expected", [
    ("same", True), ("missing", False), ("name", False), ("index", False), ("ipv6", False),
    ("other_ipv4", False), ("duplicate_address", False), ("duplicate_name", False), ("partial_links", False),
])
def test_loopback_requires_unique_ipv4_probe_address_on_same_interface(make_context, make_result, make_ping, mode, expected):
    lo = loopback_address()
    address_section = addresses(make_result, lo)
    link_section = links(make_result, link(1, "lo", False))
    if mode == "missing":
        address_section = None
    elif mode == "name":
        address_section = addresses(make_result, loopback_address(name="eth0"))
    elif mode == "index":
        address_section = addresses(make_result, loopback_address(index=2))
    elif mode == "ipv6":
        address_section = addresses(make_result, loopback_address(family=6, address="::ffff:127.0.0.1"))
    elif mode == "other_ipv4":
        address_section = addresses(make_result, loopback_address(address="127.0.0.2"))
    elif mode == "duplicate_address":
        address_section = addresses(make_result, lo, loopback_address(2, "eth0"))
    elif mode == "duplicate_name":
        address_section = addresses(make_result, lo, loopback_address(2, "lo", address="127.0.0.2"))
    elif mode == "partial_links":
        link_section = links(make_result, link(1, "lo", False), rejected=1)
    report = report_for(make_context(
        interface_statistics=link_section, local_addresses=address_section, pings=(silent(make_ping, "localhost", address_family=4),),
    ))

    if expected:
        conclusion, = report.conclusions
        assert conclusion.conclusion_id == "CORR_002.localhost"
        assert conclusion.supporting_findings == ("IFACE_003.1", "NET_001.localhost")
    else:
        assert report.conclusions == ()
        assert was_withheld(report, "CORR_002")


@pytest.mark.parametrize("ping_status, issue, outcome", [
    (S.COMPLETED, None, E.NOT_MATCHED), (S.NOT_COLLECTED, "not_requested", E.NOT_APPLICABLE),
    (S.TIMEOUT, "command_timeout", E.INSUFFICIENT_DATA), (S.FAILED, "parsing_failed", E.INSUFFICIENT_DATA),
])
def test_nonmatching_loopback_assessments_are_not_a_failed_ping(
    make_context, make_result, make_ping, ping_status, issue, outcome,
):
    ping = make_ping("localhost")
    if issue is not None:
        ping = make_result("ping.localhost", ping_status, issues=((issue, None),))
    report = report_for(make_context(
        interface_statistics=links(make_result, link(1, "lo", False)),
        local_addresses=addresses(make_result, loopback_address()), pings=(ping, silent(make_ping, "internet")),
    ))
    for evaluation in report.evaluations:
        if evaluation.rule_id == "NET_001":
            assert evaluation.status is outcome
    assert report.conclusions == ()
    assert not was_withheld(report, "CORR_002")


@pytest.mark.parametrize("response, rule", [
    ("dns_no_response", "DNS_002"), ("NXDOMAIN", "DNS_005"), ("SERVFAIL", "DNS_006"), ("REFUSED", "DNS_007"),
])
def test_same_name_dns_observations_conclude_with_optional_data_absent(make_context, make_result, response, rule):
    report = report_for(make_context(dns_query=query(make_result), dns_latency=dig(make_result, response)))

    conclusion, = report.conclusions
    assert conclusion.conclusion_id == "CORR_003.name_lookup"
    assert conclusion.supporting_findings == ("DNS_001.query", rule + ".latency")


@pytest.mark.parametrize("mode, withheld", [
    ("query_success", False), ("no_matching_response", False), ("tool_failed", False), ("budget", False),
    ("mixed_failure", True),
    ("other_name", True), ("resolved", True), ("unexpected_answer", True),
    ("unknown_answer_count", True), ("ipv4_returned", True), ("ipv6_returned", True), ("partial_ipv4", True),
])
def test_same_name_dns_holds_back_when_evidence_is_inadequate_or_conflicting(
    make_context, make_result, mode, withheld,
):
    query_result = query(make_result, resolved=mode == "query_success")
    dig_result = dig(make_result, "NXDOMAIN")
    lookups = ()
    if mode == "no_matching_response":
        dig_result = dig(make_result, "NOERROR")
    elif mode == "tool_failed":
        dig_result = make_result("dns.latency", S.UNAVAILABLE, issues=(("command_not_found", None),))
    elif mode == "budget":
        dig_result = make_result("dns.latency", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),))
    elif mode == "mixed_failure":
        dig_result = make_result("dns.latency", S.FAILED, issues=(
            ("dns_no_response", None), ("command_execution_failed", None),
        ))
    elif mode == "other_name":
        dig_result = dig(make_result, "REFUSED", name="other.example")
    elif mode == "resolved":
        dig_result = dig(make_result, "SERVFAIL", resolved=True)
    elif mode == "unexpected_answer":
        dig_result = dig(make_result, "NXDOMAIN", answer_count=1)
    elif mode == "unknown_answer_count":
        dig_result = dig(make_result, "NXDOMAIN", answer_count=None)
    elif mode in ("ipv4_returned", "partial_ipv4"):
        lookups = (dns_lookup(make_result, "example.com", ("192.0.2.20",), (), partial=mode == "partial_ipv4"),)
    elif mode == "ipv6_returned":
        lookups = (dns_lookup(make_result, "example.com", (), ("2001:db8::20",)),)
    report = report_for(make_context(dns_query=query_result, dns_latency=dig_result, dns_addresses=lookups))

    assert report.conclusions == ()
    assert was_withheld(report, "CORR_003") is withheld


@pytest.mark.parametrize("response", ["NXDOMAIN", "dns_no_response"])
def test_dns_correlation_preserves_original_case_in_evidence(make_context, make_result, response):
    report = report_for(make_context(
        dns_query=query(make_result, "EXAMPLE.com"), dns_latency=dig(make_result, response, "example.COM"),
    ))

    conclusion, = report.conclusions
    assert conclusion.conclusion_id == "CORR_003.name_lookup"
    for finding in report.findings:
        if finding.rule_id == "DNS_001":
            assert Evidence("dns.query", "resolved", False, "EXAMPLE.com") in finding.evidence
        if finding.target == "dns.latency":
            for item in finding.evidence:
                assert item.target == "example.COM"


def test_any_case_variant_with_an_address_blocks_dns_correlation(make_context, make_result):
    report = report_for(make_context(
        dns_query=query(make_result), dns_latency=dig(make_result, "NXDOMAIN", "Example.Com"),
        dns_addresses=(
            dns_lookup(make_result, "example.com", (), ()),
            dns_lookup(make_result, "EXAMPLE.COM", ("192.0.2.20",), (), partial=True),
        ),
    ))

    assert report.conclusions == ()
    for evaluation in report.correlation_evaluations:
        if evaluation.correlation_id == "CORR_003.name_lookup":
            assert evaluation.reason_code is CorrelationReasonCode.COUNTER_EVIDENCE
            break
    else:
        pytest.fail("DNS correlation evaluation missing")


@pytest.mark.parametrize("family", [None, 6])
def test_ipv4_loopback_correlation_requires_known_ipv4_ping(make_context, make_result, make_ping, family):
    report = report_for(make_context(
        interface_statistics=links(make_result, link(1, "lo", False)),
        local_addresses=addresses(make_result, loopback_address()),
        pings=(silent(make_ping, "localhost", address_family=family),),
    ))

    assert report.conclusions == ()
    assert was_withheld(report, "CORR_002")


def test_unrelated_or_empty_address_lookups_do_not_block_dns_correlation(make_context, make_result):
    report = report_for(make_context(
        dns_query=query(make_result), dns_latency=dig(make_result, "NXDOMAIN"), dns_addresses=(
            dns_lookup(make_result, "other.example", ("192.0.2.20",), ("2001:db8::20",)),
            dns_lookup(make_result, "example.com", (), ()),
        ),
    ))
    conclusion, = report.conclusions
    assert conclusion.conclusion_id == "CORR_003.name_lookup"


@pytest.mark.parametrize("target", ["192.0.2.10", "2001:db8::10", "999.1.2.3"])
def test_identical_literals_or_invalid_names_are_not_a_common_dns_name(make_context, make_result, target):
    report = report_for(make_context(
        dns_query=query(make_result, target), dns_latency=dig(make_result, "NXDOMAIN", target),
    ))
    assert report.conclusions == ()
    assert was_withheld(report, "CORR_003")


def test_icmp_loss_and_errors_require_the_same_measurement(make_context, make_ping):
    report = report_for(make_context(pings=(
        lossy(make_ping, "internet", errors=None), make_ping("google.com", icmp_errors=1),
    )))

    assert report.conclusions == ()
    assert not was_withheld(report, "CORR_004")


def full_scenario(make_result, make_ping):
    return {
        "interface_statistics": links(make_result, link(1, "lo", False), link(2, "eth0", True)),
        "local_addresses": addresses(make_result, loopback_address(), InterfaceAddresses(2, "eth0", [])),
        "dns_query": query(make_result), "dns_latency": dig(make_result, "SERVFAIL"),
        "pings": (lossy(make_ping, "google.com"), lossy(make_ping, "internet"), silent(make_ping, "localhost", address_family=4)),
    }


def enum_value(value):
    if isinstance(value, Enum):
        return value.value
    raise TypeError("expected an enum")


def test_simultaneous_correlations_have_stable_order_and_json_consumer_references(make_context, make_result, make_ping):
    report = report_for(make_context(**full_scenario(make_result, make_ping)))
    routing, loopback, dns, internet, domain = report.conclusions
    assert routing.conclusion_id == "CORR_001.ipv4"
    assert loopback.conclusion_id == "CORR_002.localhost"
    assert dns.conclusion_id == "CORR_003.name_lookup"
    assert internet.conclusion_id == "CORR_004.internet"
    assert domain.conclusion_id == "CORR_004.google.com"
    assert internet.supporting_findings == ("NET_006.internet", "NET_009.internet")
    assert domain.supporting_findings == ("NET_006.google.com", "NET_009.google.com")

    exported = json.loads(json.dumps(asdict(report), default=enum_value))
    found = {}
    for finding in exported["findings"]:
        found[finding["finding_id"]] = finding["evidence"]
    for conclusion in exported["conclusions"]:
        for identifier in conclusion["supporting_findings"]:
            assert found[identifier]
    assert exported["conclusions"][-1]["evidence_strength"] == "supported"


def test_simulated_distribution_metadata_leaves_correlations_identical(make_context, make_result, make_ping):
    expected = None
    for distribution in ("debian", "ubuntu", "linuxmint", "rhel", "rocky", "almalinux"):
        info = SystemInfo(operating_system="Linux", distribution_id=distribution)
        report = report_for(make_context(system_info=info, **full_scenario(make_result, make_ping)))
        if expected is None:
            expected = report.conclusions
        assert report.conclusions == expected


def test_large_validated_socket_finding_set_does_not_change_correlation(make_context, make_result, make_ping):
    sockets = []
    for port in range(1000, 2500):
        sockets.append(ListeningSocket(protocol="tcp", state="LISTEN", local_address="192.0.2.10", local_port=str(port)))
    report = report_for(make_context(
        listening_sockets=make_result("listening_sockets", S.COMPLETED, sockets),
        pings=(lossy(make_ping, "internet"),),
    ))
    assert len(report.findings) == 1503
    conclusion, = report.conclusions
    assert conclusion.supporting_findings == ("NET_006.internet", "NET_009.internet")


def test_correlation_rejects_an_execution_of_another_snapshot(make_context, make_result, make_ping):
    from network_diagnostic.diagnostic_analysis.correlation import correlate_findings

    context = make_context(**full_scenario(make_result, make_ping))
    execution = replace(
        execute_rules(context, ANALYSIS_RULES), snapshot_id="9b2e4c1a-7d3f-4a5b-8c6d-1e2f3a4b5c6d",
    )

    with pytest.raises(ValueError) as caught:
        correlate_findings(context, execution)
    assert "different snapshots" in str(caught.value)


def test_correlation_does_not_modify_execution_objects(make_context, make_result, make_ping):
    from network_diagnostic.diagnostic_analysis.correlation import correlate_findings

    context = make_context(**full_scenario(make_result, make_ping))
    execution = execute_rules(context, ANALYSIS_RULES)
    original = copy.deepcopy(execution)
    conclusions, limitations, evaluations = correlate_findings(context, execution)

    assert execution == original
    assert len(conclusions) == 5
    assert limitations == ()
    formed = CorrelationDecision.FORMED
    not_evaluated = CorrelationDecision.NOT_EVALUATED
    absent = CorrelationReasonCode.INPUT_FINDINGS_ABSENT
    assert evaluations == (
        CorrelationEvaluation("CORR_001.ipv4", formed, finding_ids=("ROUTE_001.ipv4", "IFACE_001.2")),
        CorrelationEvaluation("CORR_002.localhost", formed, finding_ids=("IFACE_003.1", "NET_001.localhost")),
        CorrelationEvaluation("CORR_003.name_lookup", formed, finding_ids=("DNS_001.query", "DNS_006.latency")),
        CorrelationEvaluation("CORR_004.localhost", not_evaluated, absent),
        CorrelationEvaluation("CORR_004.gateway", not_evaluated, absent),
        CorrelationEvaluation("CORR_004.internet", formed, finding_ids=("NET_006.internet", "NET_009.internet")),
        CorrelationEvaluation("CORR_004.google.com", formed, finding_ids=("NET_006.google.com", "NET_009.google.com")),
    )


@pytest.mark.parametrize("families, interface, has_default", [
    ((4,), "eth0", True), ((6,), "eth0", False), ((4, 6), "eth0", True),
    ((4,), "eth0", False), ((4, 6), "veth0", True),
])
def test_routing_correlation_is_limited_to_the_recorded_ipv4_route(
    make_context, make_result, families, interface, has_default,
):
    observed = []
    for family in families:
        if family == 4:
            observed.append(LocalAddress(4, "192.0.2.10", 24, "global"))
        else:
            observed.append(LocalAddress(6, "2001:db8::10", 64, "global"))
    rows = ["192.0.2.0/24 dev " + interface]
    summary = None
    gateway = None
    if has_default:
        rows.append("default via 192.0.2.1 dev " + interface)
        summary = interface
        gateway = "192.0.2.1"
    elif 4 not in families:
        rows.clear()
    report = report_for(make_context(
        routing=route(make_result, rows, summary, gateway),
        interface_statistics=links(make_result, link(2, interface, True), link(3, "eth1", True)),
        local_addresses=addresses(make_result, InterfaceAddresses(2, interface, observed)),
    ))

    if has_default:
        conclusion, = report.conclusions
        assert conclusion.supporting_findings == ("ROUTE_001.ipv4", "IFACE_001.2")
    else:
        assert report.conclusions == ()


def test_no_finding_or_one_finding_does_not_create_conclusions(make_context, make_result):
    not_requested = make_result("routing", S.NOT_COLLECTED, issues=(("not_requested", None),))
    empty = report_for(make_context(routing=not_requested))
    one = report_for(make_context())
    assert empty.findings == empty.conclusions == ()
    finding, = one.findings
    assert finding.rule_id == "ROUTE_001"
    assert one.conclusions == ()


def test_analysis_report_rejects_a_broken_conclusion_reference(make_context, make_ping):
    report = analyze_snapshot(make_context(pings=(lossy(make_ping, "internet"),)).snapshot)
    conclusion, = report.conclusions
    broken = replace(conclusion, supporting_findings=(conclusion.supporting_findings[0], "missing"))
    with pytest.raises(ValueError) as caught:
        replace(report, conclusions=(broken,))
    assert "refers to a finding that is not in the report" in str(caught.value)


def change_rule(rule, transform):
    def evaluate(context):
        return transform(rule.evaluate(context))

    return RuleDefinition(rule.rule_id, evaluate)


def report_with_test_rules(context, changes):
    rules = []
    for rule in ANALYSIS_RULES:
        transform = changes.get(rule.rule_id)
        if transform is not None:
            rule = change_rule(rule, transform)
        rules.append(rule)
    return build_analysis_report(context, tuple(rules), RULESET_VERSION, RULESET_LIMITATIONS)


def omit_field(field):
    def transform(result):
        findings = []
        for finding in result.findings:
            evidence = []
            for item in finding.evidence:
                if item.field != field:
                    evidence.append(item)
            findings.append(replace(finding, evidence=tuple(evidence)))
        return RuleResult(result.evaluations, tuple(findings))

    return transform


@pytest.mark.parametrize("rule, field, correlation", [
    ("IFACE_001", "lower_up", "CORR_001"),
    ("IFACE_003", "administrative_up", "CORR_002"), ("NET_001", "packets_received", "CORR_002"),
    ("DNS_001", "resolved", "CORR_003"), ("DNS_006", "dns_status", "CORR_003"), ("NET_009", "icmp_errors", "CORR_004"),
])
def test_correlation_withholds_incomplete_internal_finding_evidence(make_context, make_result, make_ping, rule, field, correlation):
    context = make_context(**full_scenario(make_result, make_ping))
    report = report_with_test_rules(context, {rule: omit_field(field)})

    assert was_withheld(report, correlation)
    for conclusion in report.conclusions:
        assert not conclusion.conclusion_id.startswith(correlation)
    if correlation == "CORR_004":
        assert report.limitations.count(
            "CORR_004 was withheld because the two findings did not cite the same ICMP measurement evidence.",
        ) == 1


@pytest.mark.parametrize("field", ["collection_status", "packets_sent", "packets_received", "icmp_errors"])
def test_matching_icmp_evidence_still_needs_required_fields(make_context, make_ping, field):
    context = make_context(pings=(lossy(make_ping, "internet"),))
    transform = omit_field(field)
    report = report_with_test_rules(context, {"NET_006": transform, "NET_009": transform})
    assert report.conclusions == ()
    assert was_withheld(report, "CORR_004")


def recite(evidence):
    def transform(result):
        item, = result.findings
        return RuleResult(result.evaluations, (replace(item, evidence=evidence),))

    return transform


def test_icmp_evidence_from_a_different_operation_is_incompatible(make_context, make_ping):
    context = make_context(pings=(lossy(make_ping, "internet"), lossy(make_ping, "google.com")))
    wrong = (Evidence("ping.google.com", "collection_status", "completed", "google.com"),)
    report = report_with_test_rules(context, {"NET_006": only_internet(wrong), "NET_009": only_internet(wrong)})
    conclusion, = report.conclusions
    assert conclusion.conclusion_id == "CORR_004.google.com"
    assert was_withheld(report, "CORR_004")


def only_internet(evidence):
    def transform(result):
        findings = []
        for finding in result.findings:
            if finding.target == "ping.internet":
                finding = replace(finding, evidence=evidence)
            findings.append(finding)
        return RuleResult(result.evaluations, tuple(findings))

    return transform


def test_unobserved_evidence_still_fails_rule_validation(make_context, make_ping):
    context = make_context(pings=(lossy(make_ping, "internet"),))
    made_up = (Evidence("ping.internet", "icmp_errors", 200, "internet"),)
    with pytest.raises(ValueError) as caught:
        report_with_test_rules(context, {"NET_009": recite(made_up)})
    assert str(caught.value) == "rule NET_009 returned evidence that is not from the snapshot"


def duplicate_finding(result):
    finding, = result.findings
    # A distinct finding key: the correlation input index must still fail closed on the shared target.
    repeated = replace(finding, finding_id=finding.finding_id + ".duplicate", discriminator="duplicate")
    return RuleResult(result.evaluations, (finding, repeated))


def test_unexpected_multiple_findings_for_one_correlation_input_raise(make_context, make_ping):
    context = make_context(pings=(lossy(make_ping, "internet"),))
    with pytest.raises(ValueError) as caught:
        report_with_test_rules(context, {"NET_009": duplicate_finding})
    assert str(caught.value) == "multiple correlation input findings for NET_009 and one target"


def test_conflicting_dns_status_findings_are_never_selected_by_order(make_context, make_result):
    context = make_context(dns_query=query(make_result), dns_latency=dig(make_result, "NXDOMAIN"))
    report = analyze_snapshot(context.snapshot)
    _, actual, _ = report.findings
    assert actual.rule_id == "DNS_005"

    def inject_status(result):
        evaluation, = result.evaluations
        finding = replace(actual, rule_id="DNS_006", finding_id="DNS_006.latency")
        return RuleResult((replace(evaluation, status=E.MATCHED),), (finding,))

    changed = report_with_test_rules(context, {"DNS_006": inject_status})
    assert changed.conclusions == ()
    assert was_withheld(changed, "CORR_003")
