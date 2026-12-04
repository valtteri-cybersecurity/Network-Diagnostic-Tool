"""Regression tests for bounded severity and incomplete diagnostic evidence."""

import copy
import json

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_service import analyze_snapshot
from network_diagnostic.diagnostic_analysis.models import EvaluationReasonCode, EvaluationStatus, Severity
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult, DnsConfiguration
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.snapshot.serialization import snapshot_to_dict
from network_diagnostic.snapshot.status import CollectionStatus


def findings_for(report, rule_id):
    findings = []
    for finding in report.findings:
        if finding.rule_id == rule_id:
            findings.append(finding)
    return findings


def configuration(make_result, servers, rejected=0, search_rejected=0):
    issues = []
    status = CollectionStatus.COMPLETED
    if rejected:
        issues.append(("parsing_failed", "nameservers"))
        status = CollectionStatus.PARTIAL
    if search_rejected:
        issues.append(("parsing_failed", "search_domains"))
        status = CollectionStatus.PARTIAL
    value = DnsConfiguration(
        resolv_conf_source="/etc/resolv.conf", nameservers=servers, search_domains=[],
        rejected_nameserver_count=rejected, rejected_search_count=search_rejected,
    )
    return make_result("dns_configuration", status, value, tuple(issues))


@pytest.mark.parametrize("ipv4, ipv6", [
    ([], ["2001:db8::80"]), (["192.0.2.80"], []), ([], []),
    (["192.0.2.80"], ["2001:db8::80"]),
])
def test_family_lookup_absence_is_informational_and_does_not_diagnose_network_failure(
    make_context, make_result, ipv4, ipv6,
):
    value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED,
        ipv4_addresses=ipv4, ipv6_addresses=ipv6,
        ipv4=AddressFamilyResult(4, ExecutionStatus.COMPLETED, addresses=ipv4),
        ipv6=AddressFamilyResult(6, ExecutionStatus.COMPLETED, addresses=ipv6),
    )
    result = make_result("dns.addresses:example.com", CollectionStatus.COMPLETED, value)
    report = analyze_snapshot(make_context(dns_addresses=(result,)).snapshot)
    findings = findings_for(report, "DNS_008")
    expected = 0
    for addresses in (ipv4, ipv6):
        if not addresses:
            expected += 1
    assert len(findings) == expected
    for finding in findings:
        assert finding.severity is Severity.INFO
        assert "network fault" in finding.description


@pytest.mark.parametrize("servers", [[], ["192.0.2.53"], ["192.0.2.1", "192.0.2.2", "192.0.2.3"]])
def test_rejected_nameservers_do_not_prove_absence_or_complete_configuration(make_context, make_result, servers):
    result = configuration(make_result, servers, rejected=1)
    report = analyze_snapshot(make_context(dns_configuration=result).snapshot)
    assert findings_for(report, "DNS_004") == []
    for evaluation in report.evaluations:
        if evaluation.rule_id == "DNS_004":
            assert evaluation.status is EvaluationStatus.INSUFFICIENT_DATA
            assert evaluation.reason_code is EvaluationReasonCode.INCOMPLETE_DATA
    assert len(findings_for(report, "SYS_001")) == 1


def test_retained_nameservers_can_still_prove_the_limit_was_exceeded(make_context, make_result):
    result = configuration(make_result, ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"], rejected=1)
    report = analyze_snapshot(make_context(dns_configuration=result).snapshot)
    findings = findings_for(report, "DNS_004")
    assert len(findings) == 1
    assert findings[0].discriminator == "nameserver_limit"
    assert findings[0].severity is Severity.INFO


@pytest.mark.parametrize("search_rejected", [0, 1])
def test_observed_empty_resolver_configuration_is_informational(make_context, make_result, search_rejected):
    result = configuration(make_result, [], search_rejected=search_rejected)
    report = analyze_snapshot(make_context(dns_configuration=result).snapshot)
    findings = findings_for(report, "DNS_004")
    assert len(findings) == 1
    assert findings[0].severity is Severity.INFO
    assert "local machine" in findings[0].description


def test_partial_collection_text_preserves_usable_entries(make_context, make_result):
    result = configuration(make_result, ["192.0.2.53"], rejected=1)
    report = analyze_snapshot(make_context(dns_configuration=result).snapshot)
    finding = findings_for(report, "SYS_006")[0]
    assert "incomplete or unavailable: nameservers" in finding.description
    assert "Usable observations were analysed" in finding.description


def test_route_summary_difference_is_not_a_confirmed_routing_failure(make_context, make_result):
    result = make_result("routing", CollectionStatus.COMPLETED, RoutingSnapshot(
        hostname="host", interface="tun0", gateway=None, routes=["default via 192.0.2.1 dev eth0"],
    ))
    report = analyze_snapshot(make_context(routing=result).snapshot)
    finding = findings_for(report, "ROUTE_004")[0]
    assert finding.severity is Severity.INFO
    assert "separately" in finding.description
    assert "does not establish a routing failure" in finding.description


@pytest.mark.parametrize("status, code", [
    (CollectionStatus.FAILED, "file_read_failed"),
    (CollectionStatus.UNAVAILABLE, "file_missing"),
    (CollectionStatus.NOT_COLLECTED, "not_requested"),
    (CollectionStatus.UNSUPPORTED, "unsupported_platform"),
])
def test_uncollected_configuration_is_never_an_empty_configuration(make_context, make_result, status, code):
    result = make_result("dns_configuration", status, issues=((code, None),))
    report = analyze_snapshot(make_context(dns_configuration=result).snapshot)
    assert findings_for(report, "DNS_004") == []


def test_real_measurement_failure_remains_visible_and_analysis_preserves_snapshot(make_context, make_result, make_ping):
    snapshot = make_context(
        dns_configuration=configuration(make_result, [], rejected=1),
        pings=(make_ping("gateway", received=0, loss=100.0, reachable=False),),
        dns_latency=make_result("dns.latency", CollectionStatus.FAILED, issues=(("dns_no_response", None),)),
    ).snapshot
    original = copy.deepcopy(snapshot)
    before = json.dumps(snapshot_to_dict(snapshot, schema_version=2), sort_keys=True)
    report = analyze_snapshot(snapshot)
    assert report == analyze_snapshot(snapshot)
    assert snapshot == original
    assert json.dumps(snapshot_to_dict(snapshot, schema_version=2), sort_keys=True) == before
    for rule_id in ("NET_004", "DNS_002"):
        findings = findings_for(report, rule_id)
        assert len(findings) == 1
        assert findings[0].severity is Severity.WARNING
    assert findings_for(report, "DNS_004") == []
