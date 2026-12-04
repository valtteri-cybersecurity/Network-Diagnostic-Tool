"""Unit tests for the DNS analysis rules DNS_001, DNS_002, DNS_004 to DNS_008 (phase 16.5)."""

import copy

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.engine import RuleDefinition, execute_rules
from network_diagnostic.diagnostic_analysis.models import EvaluationReasonCode, EvaluationStatus, Evidence, Severity
from network_diagnostic.diagnostic_analysis.rules.dns import (
    evaluate_address_family_lookup_failure, evaluate_dns_response_not_received, evaluate_name_lookup_no_address,
    evaluate_nxdomain_response, evaluate_refused_response, evaluate_resolver_configuration_limitation,
    evaluate_servfail_response,
)
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult, LinkDnsServers,
)
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
X = ExecutionStatus
DNS_001 = (RuleDefinition("DNS_001", evaluate_name_lookup_no_address),)
DNS_002 = (RuleDefinition("DNS_002", evaluate_dns_response_not_received),)
DNS_004 = (RuleDefinition("DNS_004", evaluate_resolver_configuration_limitation),)
DNS_005 = (RuleDefinition("DNS_005", evaluate_nxdomain_response),)
DNS_006 = (RuleDefinition("DNS_006", evaluate_servfail_response),)
DNS_007 = (RuleDefinition("DNS_007", evaluate_refused_response),)
DNS_008 = (RuleDefinition("DNS_008", evaluate_address_family_lookup_failure),)
ALL_RULES = DNS_001 + DNS_002 + DNS_004 + DNS_005 + DNS_006 + DNS_007 + DNS_008

UNUSABLE_CASES = [
    (S.UNAVAILABLE, "command_not_found", E.INSUFFICIENT_DATA),
    (S.UNAVAILABLE, "command_untrusted", E.INSUFFICIENT_DATA),
    (S.UNAVAILABLE, "file_missing", E.INSUFFICIENT_DATA),
    (S.FAILED, "command_permission_denied", E.INSUFFICIENT_DATA),
    (S.FAILED, "command_execution_failed", E.INSUFFICIENT_DATA),
    (S.FAILED, "parsing_failed", E.INSUFFICIENT_DATA),
    (S.FAILED, "invalid_result", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "command_timeout", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "time_budget_interrupted", E.INSUFFICIENT_DATA),
    (S.NOT_COLLECTED, "time_budget_exhausted", E.INSUFFICIENT_DATA),
    (S.NOT_COLLECTED, "not_requested", E.NOT_APPLICABLE),
    (S.UNSUPPORTED, "unsupported_platform", E.NOT_APPLICABLE),
]


def ids_of(findings):
    ids = []
    for finding in findings:
        ids.append(finding.finding_id)
    return ids


def targets_of(evaluations):
    targets = []
    for evaluation in evaluations:
        targets.append(evaluation.target)
    return targets


def statuses_of(evaluations):
    statuses = []
    for evaluation in evaluations:
        statuses.append(evaluation.status)
    return statuses


def run(context, rules, count=1):
    execution = execute_rules(context, rules)
    assert len(execution.evaluations) == count
    return execution


def query_result(make_result, resolved=True, address="192.0.2.80"):
    value = DnsQueryResult(hostname="example.com", execution_status=X.COMPLETED, resolved=resolved, ip_address=address)
    return make_result("dns.query", S.COMPLETED, value)


def latency_result(make_result, status="NOERROR", resolved=True, answers=1, latency=10.0):
    value = DnsLatencyResult(
        hostname="example.com", execution_status=X.COMPLETED, dns_status=status, resolved=resolved,
        dns_latency_ms=latency, answer_count=answers,
    )
    return make_result("dns.latency", S.COMPLETED, value)


def no_response_result(make_result):
    return make_result("dns.latency", S.FAILED, issues=(("dns_no_response", None),))


def configuration_result(make_result, nameservers, status=S.COMPLETED, issues=(), rejected=0, **changes):
    values = {
        "resolv_conf_source": "/etc/resolv.conf", "nameservers": nameservers, "search_domains": [],
        "rejected_nameserver_count": rejected,
    }
    values.update(changes)
    return make_result("dns_configuration", status, DnsConfiguration(**values), issues)


def family(version, addresses):
    return AddressFamilyResult(family=version, execution_status=X.COMPLETED, addresses=addresses)


def failed_family(version, status=X.FAILED, code="command_execution_failed"):
    return AddressFamilyResult(family=version, execution_status=status, error_code=code)


def lookup_result(make_result, hostname="example.com", ipv4=None, ipv6=None, status=S.COMPLETED, issues=()):
    value = DnsAddressResult(
        hostname=hostname, execution_status=X.COMPLETED, ipv4=ipv4, ipv6=ipv6,
    )
    if ipv4 is not None and ipv4.addresses is not None:
        value.ipv4_addresses = list(ipv4.addresses)
    if ipv6 is not None and ipv6.addresses is not None:
        value.ipv6_addresses = list(ipv6.addresses)
    if status is S.PARTIAL:
        value.execution_status = X.FAILED
        value.error_code = issues[0][0]
    return make_result("dns.addresses:" + hostname, status, value, issues)


# --- DNS_001 -------------------------------------------------------------------------


def test_dns_001_resolved_name_is_not_matched(make_context):
    execution = run(make_context(), DNS_001)

    assert execution.evaluations[0].status is E.NOT_MATCHED
    assert execution.evaluations[0].target == "dns.query"
    assert execution.findings == ()


def test_dns_001_unresolved_name_is_matched_with_evidence(make_context, make_result):
    context = make_context(dns_query=query_result(make_result, resolved=False, address=None))

    execution = run(context, DNS_001)

    assert execution.evaluations[0].status is E.MATCHED
    finding = execution.findings[0]
    assert finding.finding_id == "DNS_001.query"
    assert finding.rule_id == "DNS_001"
    assert finding.target == "dns.query"
    assert finding.severity is Severity.WARNING
    assert finding.evidence == (
        Evidence("dns.query", "collection_status", "completed", "example.com"),
        Evidence("dns.query", "resolved", False, "example.com"),
        Evidence("dns.query", "ip_address", None, "example.com"),
    )
    assert "NXDOMAIN" in finding.description
    assert "not necessarily DNS" in finding.description


@pytest.mark.parametrize(("resolved", "address"), [
    (None, None), (True, None), (False, "192.0.2.80"), (None, "192.0.2.80"),
])
def test_dns_001_missing_or_contradictory_values_are_insufficient(make_context, make_result, resolved, address):
    context = make_context(dns_query=query_result(make_result, resolved=resolved, address=address))

    execution = run(context, DNS_001)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.findings == ()


@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE_CASES)
def test_dns_001_unusable_query_gives_no_finding(make_context, make_result, status, code, expected):
    context = make_context(dns_query=make_result("dns.query", status, issues=((code, None),)))

    execution = run(context, DNS_001)

    assert execution.evaluations[0].status is expected
    assert execution.evaluations[0].reason is not None
    assert execution.findings == ()


def test_dns_001_does_not_infer_nxdomain_from_dig_status(make_context, make_result):
    context = make_context(dns_latency=latency_result(make_result, "NXDOMAIN", False, 0))

    execution = run(context, DNS_001)

    assert execution.evaluations[0].status is E.NOT_MATCHED


# --- DNS_002 -------------------------------------------------------------------------


def test_dns_002_no_response_is_matched(make_context, make_result):
    context = make_context(dns_latency=no_response_result(make_result))

    execution = run(context, DNS_002)

    assert execution.evaluations[0].status is E.MATCHED
    finding = execution.findings[0]
    assert finding.finding_id == "DNS_002.latency"
    assert finding.target == "dns.latency"
    assert finding.severity is Severity.WARNING
    assert finding.evidence == (
        Evidence("dns.latency", "collection_status", "failed", "example.com"),
        Evidence("dns.latency", "issue_code", "dns_no_response", "example.com"),
    )


def test_dns_002_any_dns_response_is_not_matched(make_context, make_result):
    context = make_context(dns_latency=latency_result(make_result, "SERVFAIL", False, 0))

    execution = run(context, DNS_002)

    assert execution.evaluations[0].status is E.NOT_MATCHED
    assert execution.findings == ()


@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE_CASES)
def test_dns_002_command_failures_are_not_no_response(make_context, make_result, status, code, expected):
    context = make_context(dns_latency=make_result("dns.latency", status, issues=((code, None),)))

    execution = run(context, DNS_002)

    assert execution.evaluations[0].status is expected
    assert execution.findings == ()


# --- DNS_005, DNS_006, DNS_007 -------------------------------------------------------

STATUS_RULES = [
    (DNS_005, "DNS_005", "NXDOMAIN", Severity.INFO),
    (DNS_006, "DNS_006", "SERVFAIL", Severity.WARNING),
    (DNS_007, "DNS_007", "REFUSED", Severity.WARNING),
]


@pytest.mark.parametrize(("rules", "rule_id", "status_text", "severity"), STATUS_RULES)
def test_response_status_is_matched_with_evidence(make_context, make_result, rules, rule_id, status_text, severity):
    context = make_context(dns_latency=latency_result(make_result, status_text, False, 0))

    execution = run(context, rules)

    assert execution.evaluations[0].status is E.MATCHED
    finding = execution.findings[0]
    assert finding.finding_id == rule_id + ".latency"
    assert finding.target == "dns.latency"
    assert finding.severity is severity
    assert finding.evidence == (
        Evidence("dns.latency", "collection_status", "completed", "example.com"),
        Evidence("dns.latency", "dns_status", status_text, "example.com"),
        Evidence("dns.latency", "resolved", False, "example.com"),
        Evidence("dns.latency", "answer_count", 0, "example.com"),
    )


@pytest.mark.parametrize(("rules", "rule_id", "status_text", "severity"), STATUS_RULES)
def test_other_statuses_do_not_match(make_context, make_result, rules, rule_id, status_text, severity):
    for candidate in ("NXDOMAIN", "SERVFAIL", "REFUSED", "NOERROR"):
        if candidate != status_text:
            context = make_context(dns_latency=latency_result(make_result, candidate, False, 0))
            execution = run(context, rules)
            assert execution.evaluations[0].status is E.NOT_MATCHED
            assert execution.findings == ()


@pytest.mark.parametrize(("rules", "rule_id", "status_text", "severity"), STATUS_RULES)
def test_noerror_without_answers_is_not_a_failure(make_context, make_result, rules, rule_id, status_text, severity):
    context = make_context(dns_latency=latency_result(make_result, "NOERROR", False, 0))

    execution = run(context, rules)

    assert execution.evaluations[0].status is E.NOT_MATCHED


@pytest.mark.parametrize(("rules", "rule_id", "status_text", "severity"), STATUS_RULES)
def test_missing_status_is_insufficient(make_context, make_result, rules, rule_id, status_text, severity):
    value = DnsLatencyResult(hostname="example.com", execution_status=X.COMPLETED, dns_status=None)
    context = make_context(dns_latency=make_result("dns.latency", S.COMPLETED, value))

    execution = run(context, rules)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.findings == ()


@pytest.mark.parametrize(("rules", "rule_id", "status_text", "severity"), STATUS_RULES)
def test_no_response_gives_unknown_status(make_context, make_result, rules, rule_id, status_text, severity):
    context = make_context(dns_latency=no_response_result(make_result))

    execution = run(context, rules)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].reason == "No DNS server replied, so the DNS response status is unknown."
    assert execution.findings == ()


@pytest.mark.parametrize(("rules", "rule_id", "status_text", "severity"), STATUS_RULES)
@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE_CASES)
def test_unusable_latency_gives_no_status_finding(
    make_context, make_result, rules, rule_id, status_text, severity, status, code, expected,
):
    context = make_context(dns_latency=make_result("dns.latency", status, issues=((code, None),)))

    execution = run(context, rules)

    assert execution.evaluations[0].status is expected
    assert execution.findings == ()


def test_status_descriptions_make_no_cause_claims(make_context, make_result):
    for rules, status_text in ((DNS_005, "NXDOMAIN"), (DNS_006, "SERVFAIL"), (DNS_007, "REFUSED")):
        context = make_context(dns_latency=latency_result(make_result, status_text, False, 0))
        description = run(context, rules).findings[0].description
        assert "DNSSEC" not in description
        assert "firewall" not in description
        assert "access control" not in description
        assert description.isascii()


# --- DNS_004 -------------------------------------------------------------------------


def test_dns_004_without_configuration_is_not_applicable(make_context):
    execution = run(make_context(), DNS_004)

    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].target == "dns_configuration"


def test_dns_004_empty_nameserver_list_is_matched(make_context, make_result):
    context = make_context(dns_configuration=configuration_result(make_result, []))

    execution = run(context, DNS_004)

    assert execution.evaluations[0].status is E.MATCHED
    assert len(execution.findings) == 1
    finding = execution.findings[0]
    assert finding.finding_id == "DNS_004.no_nameserver"
    assert finding.target == "dns_configuration"
    assert finding.severity is Severity.INFO
    assert finding.evidence == (
        Evidence("dns_configuration", "collection_status", "completed"),
        Evidence("dns_configuration", "resolv_conf_source", "/etc/resolv.conf"),
        Evidence("dns_configuration", "nameserver_count", 0),
        Evidence("dns_configuration", "rejected_nameserver_count", 0),
    )


def test_dns_004_empty_list_after_rejected_entries_is_insufficient(make_context, make_result):
    result = configuration_result(
        make_result, [], status=S.PARTIAL, issues=(("parsing_failed", "nameservers"),), rejected=2,
    )

    execution = run(make_context(dns_configuration=result), DNS_004)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].reason_code is EvaluationReasonCode.INCOMPLETE_DATA
    assert execution.findings == ()


@pytest.mark.parametrize("nameservers", [
    ["127.0.0.53"], ["192.0.2.53"], ["192.0.2.53", "2001:db8::53"], ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
])
def test_dns_004_normal_configurations_are_not_matched(make_context, make_result, nameservers):
    context = make_context(dns_configuration=configuration_result(make_result, nameservers))

    execution = run(context, DNS_004)

    assert execution.evaluations[0].status is E.NOT_MATCHED
    assert execution.findings == ()


def test_dns_004_local_stub_with_link_dns_is_not_matched(make_context, make_result):
    result = configuration_result(
        make_result, ["127.0.0.53"], resolv_conf_source="/run/systemd/resolve/stub-resolv.conf",
        global_servers=[], link_servers=[LinkDnsServers(interface_index=2, interface_name="eth0", servers=["192.0.2.53"])],
    )

    execution = run(make_context(dns_configuration=result), DNS_004)

    assert execution.evaluations[0].status is E.NOT_MATCHED


def test_dns_004_more_than_three_nameservers_is_info(make_context, make_result):
    servers = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
    context = make_context(dns_configuration=configuration_result(make_result, servers))

    execution = run(context, DNS_004)

    assert execution.evaluations[0].status is E.MATCHED
    finding = execution.findings[0]
    assert finding.finding_id == "DNS_004.nameserver_limit"
    assert finding.severity is Severity.INFO
    assert finding.evidence == (
        Evidence("dns_configuration", "collection_status", "completed"),
        Evidence("dns_configuration", "resolv_conf_source", "/etc/resolv.conf"),
        Evidence("dns_configuration", "nameserver_count", 4),
    )


@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE_CASES)
def test_dns_004_failed_collection_is_not_an_empty_list(make_context, make_result, status, code, expected):
    context = make_context(dns_configuration=make_result("dns_configuration", status, issues=((code, None),)))

    execution = run(context, DNS_004)

    assert execution.evaluations[0].status is expected
    assert execution.findings == ()


# --- DNS_008 -------------------------------------------------------------------------


def test_dns_008_without_lookups_is_not_applicable(make_context):
    execution = run(make_context(), DNS_008)

    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].target is None
    assert execution.evaluations[0].reason == "No address lookup was requested."


def test_dns_008_addresses_in_both_families_are_not_matched(make_context, make_result):
    result = lookup_result(make_result, ipv4=family(4, ["192.0.2.80"]), ipv6=family(6, ["2001:db8::80"]))

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is E.NOT_MATCHED
    assert execution.evaluations[0].target == "dns.addresses:example.com"
    assert execution.findings == ()


def test_dns_008_empty_ipv6_is_info_and_ipv4_stays_unmatched(make_context, make_result):
    result = lookup_result(make_result, ipv4=family(4, ["192.0.2.80"]), ipv6=family(6, []))

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is E.MATCHED
    assert len(execution.findings) == 1
    finding = execution.findings[0]
    assert finding.finding_id == "DNS_008.1.ipv6"
    assert finding.target == "dns.addresses:example.com"
    assert finding.severity is Severity.INFO
    assert "not indicate an IPv6 network fault" in finding.description
    assert finding.evidence == (
        Evidence("dns.addresses", "collection_status", "completed", "example.com"),
        Evidence("dns.addresses", "ipv6.execution_status", "completed", "example.com"),
        Evidence("dns.addresses", "ipv6.address_count", 0, "example.com"),
    )


def test_dns_008_empty_ipv4_is_info(make_context, make_result):
    result = lookup_result(make_result, ipv4=family(4, []), ipv6=family(6, ["2001:db8::80"]))

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is E.MATCHED
    assert execution.findings[0].finding_id == "DNS_008.1.ipv4"
    assert execution.findings[0].severity is Severity.INFO
    assert execution.findings[0].evidence[-1] == Evidence("dns.addresses", "ipv4.address_count", 0, "example.com")


def test_dns_008_both_families_empty_give_two_findings(make_context, make_result):
    result = lookup_result(make_result, ipv4=family(4, []), ipv6=family(6, []))

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert len(execution.evaluations) == 1
    assert ids_of(execution.findings) == ["DNS_008.1.ipv4", "DNS_008.1.ipv6"]


def test_dns_008_partial_result_evaluates_the_completed_family_only(make_context, make_result):
    result = lookup_result(
        make_result, ipv4=family(4, []), ipv6=failed_family(6, X.TIMEOUT, "command_timeout"),
        status=S.PARTIAL, issues=(("command_timeout", "ipv6"),),
    )

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is E.MATCHED
    assert ids_of(execution.findings) == ["DNS_008.1.ipv4"]


def test_dns_008_partial_result_with_addresses_is_insufficient(make_context, make_result):
    result = lookup_result(
        make_result, ipv4=family(4, ["192.0.2.80"]), ipv6=failed_family(6),
        status=S.PARTIAL, issues=(("command_execution_failed", "ipv6"),),
    )

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].reason == "An address family lookup did not complete, so its addresses are unknown."
    assert execution.findings == ()


def test_dns_008_legacy_result_without_families_is_insufficient(make_context, make_result):
    result = lookup_result(make_result)

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.findings == ()


@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE_CASES)
def test_dns_008_unusable_lookup_gives_no_finding(make_context, make_result, status, code, expected):
    result = make_result("dns.addresses:example.com", status, issues=((code, None),))

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is expected
    assert execution.findings == ()


def test_dns_008_failed_families_of_both_kinds_are_insufficient(make_context, make_result):
    result = make_result(
        "dns.addresses:example.com", S.FAILED,
        issues=(("command_execution_failed", "ipv4"), ("command_timeout", "ipv6")),
    )

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.findings == ()


def test_dns_008_hostnames_are_evaluated_separately(make_context, make_result):
    first = lookup_result(make_result, "example.com", ipv4=family(4, ["192.0.2.80"]), ipv6=family(6, []))
    second = lookup_result(make_result, "example.org", ipv4=family(4, ["192.0.2.81"]), ipv6=family(6, ["2001:db8::81"]))
    third = lookup_result(make_result, "example.net", ipv4=family(4, []), ipv6=family(6, ["2001:db8::82"]))

    execution = run(make_context(dns_addresses=(first, second, third)), DNS_008, 3)

    assert targets_of(execution.evaluations) == [
        "dns.addresses:example.com", "dns.addresses:example.org", "dns.addresses:example.net",
    ]
    assert statuses_of(execution.evaluations) == [E.MATCHED, E.NOT_MATCHED, E.MATCHED]
    assert ids_of(execution.findings) == ["DNS_008.1.ipv6", "DNS_008.3.ipv4"]


def test_dns_008_long_hostname_keeps_valid_identifiers(make_context, make_result):
    label = "a" * 63
    hostname = label + "." + label + "." + label + "." + "b" * 61
    result = lookup_result(make_result, hostname, ipv4=family(4, []), ipv6=family(6, []))

    execution = run(make_context(dns_addresses=(result,)), DNS_008)

    assert execution.evaluations[0].target == "dns.addresses:" + hostname
    assert len(execution.findings) == 2


# --- Shared behaviour ----------------------------------------------------------------


def test_all_rules_together_are_deterministic_and_do_not_modify_the_snapshot(make_context, make_result):
    context = make_context(
        dns_query=query_result(make_result, resolved=False, address=None),
        dns_latency=latency_result(make_result, "REFUSED", False, 0),
        dns_configuration=configuration_result(make_result, []),
        dns_addresses=(lookup_result(make_result, ipv4=family(4, []), ipv6=family(6, [])),),
    )
    before = copy.deepcopy(context.snapshot)

    first = execute_rules(context, ALL_RULES)
    second = execute_rules(context, ALL_RULES)

    assert first == second
    assert context.snapshot == before
    assert statuses_of(first.evaluations[:3]) == [E.MATCHED, E.NOT_MATCHED, E.MATCHED]
    ids = ids_of(first.findings)
    assert len(ids) == len(set(ids))


def test_default_context_gives_no_dns_finding(make_context):
    execution = execute_rules(make_context(), ALL_RULES)

    assert execution.findings == ()
    statuses = {}
    for evaluation in execution.evaluations:
        statuses[evaluation.rule_id] = evaluation.status
    assert statuses["DNS_001"] is E.NOT_MATCHED
    assert statuses["DNS_002"] is E.NOT_MATCHED
    assert statuses["DNS_004"] is E.NOT_APPLICABLE
    assert statuses["DNS_005"] is E.NOT_MATCHED
    assert statuses["DNS_008"] is E.NOT_APPLICABLE


def test_texts_are_printable_ascii_and_make_no_remediation_claims(make_context, make_result):
    context = make_context(
        dns_query=query_result(make_result, resolved=False, address=None),
        dns_latency=no_response_result(make_result),
        dns_configuration=configuration_result(make_result, []),
        dns_addresses=(lookup_result(make_result, ipv4=family(4, []), ipv6=family(6, [])),),
    )

    execution = execute_rules(context, ALL_RULES)

    assert execution.findings
    for finding in execution.findings:
        assert finding.severity is not Severity.CRITICAL
        for text in (finding.title, finding.description):
            for character in text:
                assert " " <= character <= "~"
            assert "should" not in text.lower()
            assert "restart" not in text.lower()


def test_unrequested_dns_query_and_latency_are_not_applicable(make_context, make_result):
    context = make_context(
        dns_query=make_result("dns.query", S.NOT_COLLECTED, issues=(("not_requested", None),)),
        dns_latency=make_result("dns.latency", S.NOT_COLLECTED, issues=(("not_requested", None),)),
    )

    execution = execute_rules(context, DNS_001 + DNS_002 + DNS_005)

    for evaluation in execution.evaluations:
        assert evaluation.status is E.NOT_APPLICABLE
    assert execution.findings == ()


def test_time_budget_exhausted_reason_is_reported(make_context, make_result):
    context = make_context(
        dns_latency=make_result("dns.latency", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),)),
    )

    execution = run(context, DNS_006)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].reason == (
        "The DNS response measurement was not started because the time budget ran out."
    )
