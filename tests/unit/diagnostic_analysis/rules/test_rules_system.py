"""Unit tests for System & Collection Analysis, SYS_001 to SYS_006 (phases 15.4 and 16.1).

Every result goes through the rule execution engine, which also checks that
the evidence comes from the snapshot and that findings match their evaluations.
"""

import copy

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.engine import execute_rules
from network_diagnostic.diagnostic_analysis.evidence import collection_evidence
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Evidence, Severity
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_VERSION
from network_diagnostic.diagnostic_analysis.rules import system
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult, DnsConfiguration
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, LocalAddress, LocalIpConfiguration,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, CollectionStatus

S = CollectionStatus
E = EvaluationStatus
SYS_RULE_IDS = ("SYS_001", "SYS_002", "SYS_003", "SYS_004", "SYS_005", "SYS_006")
OPERATION_RULE_IDS = ("SYS_001", "SYS_002", "SYS_003", "SYS_004")


def sys_rules():
    rules = []
    for rule in ANALYSIS_RULES:
        if rule.rule_id in SYS_RULE_IDS:
            rules.append(rule)
    return tuple(rules)


def run(context):
    return execute_rules(context, sys_rules())


def evaluation_of(execution, rule_id, target):
    for evaluation in execution.evaluations:
        if evaluation.rule_id == rule_id and evaluation.target == target:
            return evaluation
    raise AssertionError((rule_id, target))


def findings_of(execution, rule_id, target=None):
    found = []
    for finding in execution.findings:
        if finding.rule_id != rule_id:
            continue
        if target is None or finding.target == target:
            found.append(finding)
    return found


def finding_ids(execution):
    ids = []
    for finding in execution.findings:
        ids.append(finding.finding_id)
    return ids


# --- Registry and classification -----------------------------------------------------


def test_rules_are_registered_once_in_their_order():
    rule_ids = []
    for rule in ANALYSIS_RULES:
        rule_ids.append(rule.rule_id)
    assert rule_ids == list(SYS_RULE_IDS) + [
        "NET_004", "NET_001", "NET_005", "NET_006", "NET_009",
        "DNS_001", "DNS_002", "DNS_004", "DNS_005", "DNS_006", "DNS_007", "DNS_008",
        "LINK_001", "LINK_002", "LINK_003", "LINK_004", "SEC_001", "SEC_002", "SEC_003",
        "IFACE_001", "IFACE_002", "IFACE_003", "IP_001", "IP_002", "IP_003", "IP_004",
        "ROUTE_001", "ROUTE_002", "ROUTE_003", "ROUTE_004", "ROUTE_005", "ROUTE_006",
    ]
    assert len(set(rule_ids)) == len(rule_ids)
    assert RULESET_VERSION == "0.9.1"


def test_every_snapshot_code_has_exactly_one_classification():
    groups = (
        system.GENERAL_FAILURES, system.UNTRUSTED_FAILURES, system.PERMISSION_FAILURES,
        system.UNAVAILABLE_FAILURES, system.NOT_APPLICABLE_CODES, system.UNKNOWN_OUTCOME_CODES,
    )
    for code in COLLECTION_ISSUE_MESSAGES:
        classified = 0
        for group in groups:
            if code in group:
                classified += 1
        if code == "dns_no_response":
            classified += 1
        assert classified == 1, code
    for code in system.TECHNICAL_CODES:
        assert code in COLLECTION_ISSUE_MESSAGES


def test_ownership_follows_the_code_meaning():
    assert list(system.UNTRUSTED_FAILURES) == ["command_untrusted"]
    assert list(system.PERMISSION_FAILURES) == ["command_permission_denied", "file_permission_denied"]
    assert list(system.UNAVAILABLE_FAILURES) == ["command_not_found", "command_unavailable"]
    assert system.TIME_BUDGET_CODES == ("time_budget_exhausted", "time_budget_interrupted")
    assert list(system.SYSTEM_INFO_PERMISSION_FAILURES) == ["permission_denied"]
    for code in system.SYSTEM_INFO_PERMISSION_FAILURES:
        assert code not in system.SYSTEM_INFO_GENERAL_FAILURES


# --- Nothing to report ---------------------------------------------------------------


def test_complete_collection_gives_no_findings(make_context):
    execution = run(make_context())

    assert execution.findings == ()
    for rule_id in ("SYS_001", "SYS_002", "SYS_003", "SYS_004", "SYS_006"):
        for target in ("routing", "interfaces", "listening_sockets", "dns.query", "dns.latency"):
            assert evaluation_of(execution, rule_id, target).status is E.NOT_MATCHED
    assert evaluation_of(execution, "SYS_001", "system_info").reason == "System information was not collected."
    assert evaluation_of(execution, "SYS_003", "system_info").status is E.NOT_APPLICABLE
    sys_005 = evaluation_of(execution, "SYS_005", None)
    assert sys_005.status is E.NOT_APPLICABLE
    assert sys_005.reason == "No shared time budget was set for the snapshot."


def test_operations_missing_from_an_older_snapshot_are_not_evaluated(make_context):
    # The default context has no local addresses, DNS configuration or interface statistics.
    execution = run(make_context())

    for evaluation in execution.evaluations:
        assert evaluation.target not in ("local_addresses", "dns_configuration", "interface_statistics")


def test_empty_successful_observation_is_not_a_collection_failure(make_context, make_result):
    execution = run(make_context(listening_sockets=make_result("listening_sockets", S.COMPLETED, [])))

    for rule_id in ("SYS_001", "SYS_006"):
        assert evaluation_of(execution, rule_id, "listening_sockets").status is E.NOT_MATCHED


def test_total_ping_loss_is_not_a_collection_failure(make_context, make_ping):
    execution = run(make_context(pings=(make_ping("gateway", received=0, loss=100.0, reachable=False),)))

    assert evaluation_of(execution, "SYS_001", "ping.gateway").status is E.NOT_MATCHED
    assert execution.findings == ()


def test_dns_no_response_is_not_a_tool_failure(make_context, make_result):
    execution = run(make_context(
        dns_latency=make_result("dns.latency", S.FAILED, issues=(("dns_no_response", None),)),
    ))

    for rule_id in ("SYS_001", "SYS_002", "SYS_003", "SYS_004", "SYS_006"):
        assert evaluation_of(execution, rule_id, "dns.latency").status is E.NOT_MATCHED
    assert execution.findings == ()


# --- Every technical code and its owner ----------------------------------------------

# (code, status, owner, title); every one is a requested DNS query that failed: ERROR.
COMMAND_FAILURES = [
    ("command_start_failed", S.FAILED, "SYS_001", "Diagnostic command could not be started"),
    ("command_execution_failed", S.FAILED, "SYS_001", "Diagnostic command failed"),
    ("command_failed", S.FAILED, "SYS_001", "Diagnostic command failed"),
    ("command_incomplete_output", S.FAILED, "SYS_001", "Diagnostic command output incomplete"),
    ("command_output_limit_exceeded", S.FAILED, "SYS_001", "Diagnostic command output too large"),
    ("command_timeout", S.TIMEOUT, "SYS_001", "Diagnostic command timed out"),
    ("parsing_failed", S.FAILED, "SYS_001", "Diagnostic output could not be parsed"),
    ("invalid_result", S.FAILED, "SYS_001", "Diagnostic result was invalid"),
    ("measurement_failed", S.FAILED, "SYS_001", "Diagnostic measurement did not complete"),
    ("command_untrusted", S.UNAVAILABLE, "SYS_002", "Diagnostic command not accepted as trusted"),
    ("command_permission_denied", S.FAILED, "SYS_003", "Permission denied for diagnostic command"),
    ("command_not_found", S.UNAVAILABLE, "SYS_004", "Diagnostic command not found"),
    ("command_unavailable", S.UNAVAILABLE, "SYS_004", "Diagnostic command unavailable"),
]


@pytest.mark.parametrize(("code", "status", "owner", "title"), COMMAND_FAILURES)
def test_technical_command_failure_has_one_finding_from_its_owner(make_context, make_result, code, status, owner, title):
    execution = run(make_context(dns_query=make_result("dns.query", status, issues=((code, None),))))

    assert len(execution.findings) == 1
    finding = execution.findings[0]
    assert finding.finding_id == owner + ".4." + code
    assert finding.rule_id == owner
    assert finding.target == "dns.query"
    assert finding.category == "collection"
    assert finding.severity is Severity.ERROR
    assert finding.title == title
    assert finding.description.startswith("The DNS query diagnostic was not fully collected because ")
    assert finding.evidence == (
        Evidence("dns.query", "collection_status", status.value, "example.com"),
        Evidence("dns.query", "issue_code", code, "example.com"),
    )
    for rule_id in OPERATION_RULE_IDS:
        expected = E.NOT_MATCHED
        if rule_id == owner:
            expected = E.MATCHED
        assert evaluation_of(execution, rule_id, "dns.query").status is expected
    # A failure without usable data is no partial collection.
    assert evaluation_of(execution, "SYS_006", "dns.query").status is E.NOT_MATCHED


FILE_FAILURES = [
    ("file_missing", S.UNAVAILABLE, "SYS_001", "Configuration file missing", Severity.INFO),
    ("file_permission_denied", S.FAILED, "SYS_003", "Permission denied for configuration file", Severity.ERROR),
    ("file_unsafe", S.FAILED, "SYS_001", "Configuration file not read safely", Severity.ERROR),
    ("file_too_large", S.FAILED, "SYS_001", "Configuration file too large", Severity.ERROR),
    ("file_invalid_encoding", S.FAILED, "SYS_001", "Configuration file encoding invalid", Severity.ERROR),
    ("file_read_failed", S.FAILED, "SYS_001", "Configuration file could not be read", Severity.ERROR),
]


@pytest.mark.parametrize(("code", "status", "owner", "title", "severity"), FILE_FAILURES)
def test_configuration_file_failures(make_context, make_result, code, status, owner, title, severity):
    execution = run(make_context(dns_configuration=make_result("dns_configuration", status, issues=((code, None),))))

    assert len(execution.findings) == 1
    assert execution.findings[0].rule_id == owner
    assert execution.findings[0].title == title
    assert execution.findings[0].severity is severity


def test_every_technical_code_is_tested():
    covered = []
    for code, status, owner, title in COMMAND_FAILURES:
        covered.append(code)
    for code, status, owner, title, severity in FILE_FAILURES:
        covered.append(code)
    assert sorted(covered) == sorted(system.TECHNICAL_CODES)


def test_command_timeout_is_not_the_time_budget(make_context, make_result):
    execution = run(make_context(
        pings=(make_result("ping.gateway", S.TIMEOUT, issues=(("command_timeout", None),)),),
    ))

    assert finding_ids(execution) == ["SYS_001.4.command_timeout"]
    assert "not the shared time budget" in execution.findings[0].description
    assert evaluation_of(execution, "SYS_005", None).status is E.NOT_APPLICABLE


# --- SYS_002, SYS_003 and SYS_004 texts ----------------------------------------------


def test_untrusted_command_is_a_safety_restriction_not_a_compromise(make_context, make_result):
    execution = run(make_context(
        pings=(make_result("ping.gateway", S.UNAVAILABLE, issues=(("command_untrusted", None),)),),
    ))

    finding = findings_of(execution, "SYS_002")[0]
    assert finding.severity is Severity.ERROR
    text = (finding.title + " " + finding.description).lower()
    assert "safety restriction" in text
    assert "does not show that the system or the command has been tampered with" in text
    for word in ("malware", "attacker", "hijack", "compromised", "path", "sudo", "disable"):
        assert word not in text


@pytest.mark.parametrize("code", ["command_permission_denied", "file_permission_denied"])
def test_permission_denial_names_no_unconfirmed_mechanism(make_context, make_result, code):
    execution = run(make_context(dns_configuration=make_result("dns_configuration", S.FAILED, issues=((code, None),))))

    finding = findings_of(execution, "SYS_003", "dns_configuration")[0]
    text = finding.description.lower()
    assert text.startswith("the dns configuration diagnostic was not fully collected because permission")
    assert "the mechanism that denied it is not identified" in text
    for word in ("selinux", "apparmor", "group", "capabilit", "owner", "root", "sudo"):
        assert word not in text


@pytest.mark.parametrize(("code", "severity"), [
    ("command_not_found", Severity.INFO),
    ("command_unavailable", Severity.INFO),
    ("command_untrusted", Severity.ERROR),
    ("command_permission_denied", Severity.ERROR),
])
def test_missing_network_manager_is_an_optional_tool(make_context, make_result, code, severity):
    status = S.UNAVAILABLE
    if code == "command_permission_denied":
        status = S.FAILED
    execution = run(make_context(interfaces=make_result("interfaces", status, issues=((code, None),))))

    assert len(execution.findings) == 1
    finding = execution.findings[0]
    assert finding.severity is severity
    assert finding.description.startswith("The NetworkManager interface diagnostic")
    if severity is Severity.INFO:
        assert finding.rule_id == "SYS_004"
        assert finding.description.endswith("The tool is optional, and its absence is not a network fault.")


def test_unavailable_command_does_not_claim_that_it_is_not_installed(make_context, make_result):
    execution = run(make_context(
        listening_sockets=make_result("listening_sockets", S.UNAVAILABLE, issues=(("command_unavailable", None),)),
    ))

    finding = findings_of(execution, "SYS_004")[0]
    assert finding.description.endswith("Whether the tool is installed is not known.")
    assert "not installed" not in finding.description


@pytest.mark.parametrize("target", ["localhost", "gateway", "internet", "google.com"])
def test_missing_ping_is_a_tool_finding_of_the_measurement(make_context, make_result, target):
    execution = run(make_context(
        pings=(make_result("ping." + target, S.UNAVAILABLE, issues=(("command_not_found", None),)),),
    ))

    assert finding_ids(execution) == ["SYS_004.4.command_not_found"]
    assert execution.findings[0].severity is Severity.ERROR


# --- Partial results and SYS_006 -----------------------------------------------------


def resolved_configuration():
    return DnsConfiguration(
        resolv_conf_source="/run/systemd/resolve/stub-resolv.conf", nameservers=["127.0.0.53"], search_domains=[],
    )


@pytest.mark.parametrize(("code", "owner", "severity"), [
    ("command_not_found", "SYS_004", Severity.INFO),
    ("command_untrusted", "SYS_002", Severity.WARNING),
    ("command_permission_denied", "SYS_003", Severity.WARNING),
    ("command_timeout", "SYS_001", Severity.WARNING),
])
def test_missing_resolvectl_part_is_a_partial_collection(make_context, make_result, code, owner, severity):
    result = make_result("dns_configuration", S.PARTIAL, resolved_configuration(), ((code, "resolver_servers"),))

    execution = run(make_context(dns_configuration=result))

    cause = findings_of(execution, owner, "dns_configuration")
    assert len(cause) == 1
    assert cause[0].severity is severity
    assert cause[0].evidence[1] == Evidence("dns_configuration", "resolver_servers.issue_code", code)
    partial = findings_of(execution, "SYS_006", "dns_configuration")
    assert len(partial) == 1
    assert partial[0].finding_id == "SYS_006.4.partial"
    assert partial[0].severity is Severity.INFO
    assert partial[0].description == (
        "The DNS configuration diagnostic returned usable data, but these parts are incomplete or unavailable: "
        "resolver_servers. Usable observations were analysed; a partial collection does not show a partial "
        "network fault."
    )
    assert len(execution.findings) == 2


def test_partial_routing_names_every_missing_part_once(make_context, make_result):
    issues = (
        ("command_execution_failed", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    )
    result = make_result("routing", S.PARTIAL, RoutingSnapshot(hostname="host"), issues)

    execution = run(make_context(routing=result))

    # The dependent fields do not duplicate the original failure ...
    cause = findings_of(execution, "SYS_001", "routing")
    assert len(cause) == 1
    assert cause[0].finding_id == "SYS_001.1.command_execution_failed"
    assert cause[0].evidence == (
        Evidence("routing", "collection_status", "partial"),
        Evidence("routing", "routes.issue_code", "command_execution_failed"),
    )
    # ... but the coverage note names every missing part.
    partial = findings_of(execution, "SYS_006", "routing")[0]
    assert "incomplete or unavailable: routes, interface, ip_address, gateway." in partial.description
    assert partial.evidence == collection_evidence(result)
    assert len(execution.findings) == 2


def test_several_issues_with_one_code_give_one_finding(make_context, make_result):
    configuration = LocalIpConfiguration(
        interfaces=[InterfaceAddresses(
            interface_index=2, interface_name="eth0",
            addresses=[LocalAddress(family=4, address="192.0.2.10", prefix_length=24, scope="global")],
            rejected_address_count=1,
        )],
        rejected_interface_count=1,
    )
    issues = (("parsing_failed", "interfaces"), ("parsing_failed", "addresses"))
    result = make_result("local_addresses", S.PARTIAL, configuration, issues)

    execution = run(make_context(local_addresses=result))

    findings = findings_of(execution, "SYS_001", "local_addresses")
    assert len(findings) == 1
    assert findings[0].severity is Severity.WARNING
    assert findings[0].evidence == (
        Evidence("local_addresses", "collection_status", "partial"),
        Evidence("local_addresses", "interfaces.issue_code", "parsing_failed"),
        Evidence("local_addresses", "addresses.issue_code", "parsing_failed"),
    )
    assert "incomplete or unavailable: interfaces, addresses." in findings_of(execution, "SYS_006", "local_addresses")[0].description


def ipv4_only_lookup(make_result, ipv6_code, ipv6_status=ExecutionStatus.FAILED):
    value = DnsAddressResult(
        hostname="example.com", execution_status=ipv6_status, ipv4_addresses=["192.0.2.80"],
        ipv4=AddressFamilyResult(family=4, execution_status=ExecutionStatus.COMPLETED, addresses=["192.0.2.80"]),
        ipv6=AddressFamilyResult(family=6, execution_status=ipv6_status, error_code=ipv6_code),
    )
    return make_result("dns.addresses:example.com", S.PARTIAL, value, ((ipv6_code, "ipv6"),))


def test_ipv4_lookup_succeeded_and_ipv6_lookup_failed(make_context, make_result):
    execution = run(make_context(dns_addresses=(ipv4_only_lookup(make_result, "command_timeout"),)))

    assert finding_ids(execution) == ["SYS_001.6.command_timeout", "SYS_006.6.partial"]
    assert execution.findings[0].severity is Severity.WARNING
    assert "incomplete or unavailable: ipv6." in execution.findings[1].description


def test_ipv6_part_skipped_by_the_time_budget(make_context, make_result):
    result = ipv4_only_lookup(make_result, "time_budget_exhausted", ExecutionStatus.SKIPPED)

    execution = run(make_context(dns_addresses=(result,), time_budget_seconds=10.0, time_budget_exhausted=True))

    assert finding_ids(execution) == ["SYS_005.snapshot", "SYS_006.6.partial"]
    for rule_id in OPERATION_RULE_IDS:
        evaluation = evaluation_of(execution, rule_id, "dns.addresses:example.com")
        assert evaluation.status is E.INSUFFICIENT_DATA
        assert evaluation.reason == (
            "The time budget stopped or prevented the collection, so its technical outcome is unknown."
        )


# --- SYS_005 -------------------------------------------------------------------------


def budget_context(make_context, make_result, make_ping):
    return make_context(
        time_budget_seconds=20.0, time_budget_exhausted=True,
        pings=(
            make_ping("localhost"), make_ping("gateway"),
            make_result("ping.internet", S.TIMEOUT, issues=(("time_budget_interrupted", None),)),
            make_result("ping.google.com", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),)),
        ),
        dns_query=make_result("dns.query", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),)),
        dns_latency=make_result("dns.latency", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),)),
    )


def test_time_budget_gives_one_snapshot_finding(make_context, make_result, make_ping):
    execution = run(budget_context(make_context, make_result, make_ping))

    budget = findings_of(execution, "SYS_005")
    assert len(budget) == 1
    finding = budget[0]
    assert finding.finding_id == "SYS_005.snapshot"
    assert finding.target is None
    assert finding.severity is Severity.WARNING
    assert finding.description == (
        "The shared time budget of the snapshot ran out. Parts stopped while running: 1. Parts not started: 3. "
        "Their observations are missing; this does not show a slow or unavailable network."
    )
    assert finding.evidence == (
        Evidence("snapshot", "time_budget_seconds", 20.0, None, "s"),
        Evidence("snapshot", "time_budget_exhausted", True),
        Evidence("ping.internet", "collection_status", "timeout", "internet"),
        Evidence("ping.internet", "issue_code", "time_budget_interrupted", "internet"),
        Evidence("ping.google.com", "collection_status", "not_collected", "google.com"),
        Evidence("ping.google.com", "issue_code", "time_budget_exhausted", "google.com"),
        Evidence("dns.query", "collection_status", "not_collected", "example.com"),
        Evidence("dns.query", "issue_code", "time_budget_exhausted", "example.com"),
        Evidence("dns.latency", "collection_status", "not_collected", "example.com"),
        Evidence("dns.latency", "issue_code", "time_budget_exhausted", "example.com"),
    )
    # The budget is the only finding; each operation keeps its own evaluation.
    assert len(execution.findings) == 1
    assert evaluation_of(execution, "SYS_001", "ping.internet").status is E.INSUFFICIENT_DATA
    assert evaluation_of(execution, "SYS_001", "dns.query").status is E.INSUFFICIENT_DATA
    assert evaluation_of(execution, "SYS_001", "ping.gateway").status is E.NOT_MATCHED


def test_budget_that_was_not_used_up(make_context):
    execution = run(make_context(time_budget_seconds=30.0))

    assert evaluation_of(execution, "SYS_005", None).status is E.NOT_MATCHED
    assert execution.findings == ()


def test_exhausted_flag_alone_is_matched_with_its_snapshot_evidence(make_context):
    execution = run(make_context(time_budget_seconds=5, time_budget_exhausted=True))

    finding = findings_of(execution, "SYS_005")[0]
    assert finding.evidence == (
        Evidence("snapshot", "time_budget_seconds", 5, None, "s"), Evidence("snapshot", "time_budget_exhausted", True),
    )
    assert "Parts stopped while running: 0. Parts not started: 0." in finding.description


def test_system_info_skipped_by_the_time_budget(make_context):
    info = SystemInfo(issues=(SystemInfoIssue("system", "time_budget_exhausted"),))

    execution = run(make_context(system_info=info, time_budget_seconds=1.0, time_budget_exhausted=True))

    finding = findings_of(execution, "SYS_005")[0]
    assert finding.evidence[-1] == Evidence("system_info", "system.issue_code", "time_budget_exhausted")
    assert "Parts not started: 1." in finding.description
    assert evaluation_of(execution, "SYS_001", "system_info").status is E.INSUFFICIENT_DATA
    assert evaluation_of(execution, "SYS_003", "system_info").status is E.INSUFFICIENT_DATA


# --- Several failures ----------------------------------------------------------------


def lookup_failure(make_result, ipv4_code, ipv6_code, status=S.FAILED):
    return make_result("dns.addresses:example.com", status, issues=((ipv4_code, "ipv4"), (ipv6_code, "ipv6")))


def test_one_operation_with_several_distinct_failures(make_context, make_result):
    result = lookup_failure(make_result, "command_timeout", "command_permission_denied")

    execution = run(make_context(dns_addresses=(result,)))

    assert finding_ids(execution) == ["SYS_001.6.command_timeout", "SYS_003.6.command_permission_denied"]
    for finding in execution.findings:
        assert finding.severity is Severity.ERROR
    assert execution.findings[0].evidence[1] == Evidence(
        "dns.addresses", "ipv4.issue_code", "command_timeout", "example.com",
    )
    assert execution.findings[1].evidence[1] == Evidence(
        "dns.addresses", "ipv6.issue_code", "command_permission_denied", "example.com",
    )
    assert execution.findings[0].description.startswith("The address lookup diagnostic")


def test_technical_failure_next_to_a_part_skipped_by_the_time_budget(make_context, make_result):
    result = lookup_failure(make_result, "command_not_found", "time_budget_exhausted", S.UNAVAILABLE)

    execution = run(make_context(dns_addresses=(result,), time_budget_seconds=3.0, time_budget_exhausted=True))

    assert finding_ids(execution) == ["SYS_004.6.command_not_found", "SYS_005.snapshot"]
    assert evaluation_of(execution, "SYS_001", "dns.addresses:example.com").status is E.NOT_MATCHED


def test_simultaneous_failures_of_several_operations(make_context, make_result):
    pings = []
    for target in ("localhost", "gateway", "internet", "google.com"):
        pings.append(make_result("ping." + target, S.UNAVAILABLE, issues=(("command_not_found", None),)))
    context = make_context(
        interfaces=make_result("interfaces", S.UNAVAILABLE, issues=(("command_untrusted", None),)),
        listening_sockets=make_result("listening_sockets", S.FAILED, issues=(("parsing_failed", None),)),
        pings=tuple(pings),
    )

    execution = run(context)

    assert finding_ids(execution) == [
        "SYS_001.3.parsing_failed", "SYS_002.2.command_untrusted", "SYS_004.4.command_not_found",
        "SYS_004.5.command_not_found", "SYS_004.6.command_not_found", "SYS_004.7.command_not_found",
    ]
    assert execution.findings[3].description.startswith("The gateway ICMP diagnostic")
    assert execution.findings[5].description.startswith("The google.com ICMP diagnostic")


def test_long_address_lookup_target_is_evaluated(make_context, make_result):
    hostname = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61
    result = make_result("dns.addresses:" + hostname, S.FAILED, issues=(("parsing_failed", "ipv4"),
                                                                         ("parsing_failed", "ipv6")))

    execution = run(make_context(dns_addresses=(result,)))

    assert len(findings_of(execution, "SYS_001", "dns.addresses:" + hostname)) == 1


# --- Not applicable and unknown outcomes ---------------------------------------------

UNKNOWN_BUDGET = "The time budget stopped or prevented the collection, so its technical outcome is unknown."


@pytest.mark.parametrize(("status", "code", "expected", "reason"), [
    (S.NOT_COLLECTED, "not_requested", E.NOT_APPLICABLE, "The operation was not requested."),
    (S.UNSUPPORTED, "unsupported_platform", E.NOT_APPLICABLE, "The operation is not supported on this platform."),
    (S.NOT_COLLECTED, "time_budget_exhausted", E.INSUFFICIENT_DATA, UNKNOWN_BUDGET),
    (S.TIMEOUT, "time_budget_interrupted", E.INSUFFICIENT_DATA, UNKNOWN_BUDGET),
])
def test_unperformed_operations_are_not_failures(make_context, make_result, status, code, expected, reason):
    context = make_context(listening_sockets=make_result("listening_sockets", status, issues=((code, None),)))

    execution = run(context)

    for rule_id in OPERATION_RULE_IDS:
        evaluation = evaluation_of(execution, rule_id, "listening_sockets")
        assert evaluation.status is expected
        assert evaluation.reason == reason
    sys_006 = evaluation_of(execution, "SYS_006", "listening_sockets").status
    if expected is E.NOT_APPLICABLE:
        assert sys_006 is E.NOT_APPLICABLE
    else:
        assert sys_006 is E.NOT_MATCHED
    for finding in execution.findings:
        assert finding.rule_id == "SYS_005"


def test_missing_gateway_dependency_is_an_unknown_outcome_not_a_failure(make_context, make_result):
    context = make_context(
        pings=(make_result("ping.gateway", S.UNAVAILABLE, issues=(("dependency_unavailable", None),)),),
    )

    execution = run(context)

    for rule_id in OPERATION_RULE_IDS:
        evaluation = evaluation_of(execution, rule_id, "ping.gateway")
        assert evaluation.status is E.INSUFFICIENT_DATA
        assert evaluation.reason == (
            "The operation depends on an observation that was unavailable, so its own outcome is unknown."
        )
    assert execution.findings == ()


# --- System information --------------------------------------------------------------


def test_clean_system_info_is_not_matched(make_context):
    execution = run(make_context(system_info=SystemInfo(operating_system="Linux", distribution_id="debian")))

    assert evaluation_of(execution, "SYS_001", "system_info").status is E.NOT_MATCHED
    assert evaluation_of(execution, "SYS_003", "system_info").status is E.NOT_MATCHED


@pytest.mark.parametrize(("issues", "expected_ids", "severity"), [
    ((SystemInfoIssue("os_release", "permission_denied"),), ["SYS_003.6.permission_denied"], Severity.WARNING),
    ((SystemInfoIssue("os_release", "source_missing"),), ["SYS_001.6.source_missing"], Severity.INFO),
    ((SystemInfoIssue("uname", "read_failed"), SystemInfoIssue("os_release", "unsafe_file")),
     ["SYS_001.6.read_failed", "SYS_001.6.unsafe_file"], Severity.WARNING),
    ((SystemInfoIssue("system", "time_budget_exhausted"), SystemInfoIssue("uname", "read_failed")),
     ["SYS_001.6.read_failed"], Severity.WARNING),
])
def test_system_info_issues_are_matched_by_their_owner(make_context, issues, expected_ids, severity):
    execution = run(make_context(system_info=SystemInfo(operating_system="Linux", issues=issues)))

    ids = []
    for finding in execution.findings:
        if finding.target == "system_info":
            ids.append(finding.finding_id)
            assert finding.severity is severity
    assert ids == expected_ids


def test_system_info_permission_and_read_failures_have_separate_owners(make_context):
    issues = (SystemInfoIssue("os_release", "permission_denied"), SystemInfoIssue("uname", "read_failed"))

    execution = run(make_context(system_info=SystemInfo(issues=issues)))

    assert finding_ids(execution) == ["SYS_001.6.read_failed", "SYS_003.6.permission_denied"]


def test_invalid_values_of_several_fields_give_one_finding(make_context):
    issues = (SystemInfoIssue("distribution_name", "invalid_value"), SystemInfoIssue("kernel_release", "invalid_value"))

    findings = findings_of(run(make_context(system_info=SystemInfo(issues=issues))), "SYS_001", "system_info")

    assert len(findings) == 1
    assert findings[0].evidence == (
        Evidence("system_info", "distribution_name.issue_code", "invalid_value"),
        Evidence("system_info", "kernel_release.issue_code", "invalid_value"),
    )


@pytest.mark.parametrize(("code", "expected"), [
    ("time_budget_exhausted", E.INSUFFICIENT_DATA), ("unsupported_platform", E.NOT_APPLICABLE),
])
def test_unperformed_system_info(make_context, code, expected):
    info = SystemInfo(issues=(SystemInfoIssue("system", code),))

    execution = run(make_context(system_info=info))

    assert evaluation_of(execution, "SYS_001", "system_info").status is expected
    assert evaluation_of(execution, "SYS_003", "system_info").status is expected
    for finding in execution.findings:
        assert finding.rule_id == "SYS_005"


# --- Integrity -----------------------------------------------------------------------


def test_issue_evidence_must_exist(make_result):
    result = make_result("dns.query", S.FAILED, issues=(("parsing_failed", None),))
    other = make_result("dns.query", S.FAILED, issues=(("invalid_result", None),))

    with pytest.raises(ValueError) as caught:
        system._issue_evidence(collection_evidence(other), result.issues[0])

    assert str(caught.value) == "issue evidence is missing"


def test_findings_are_deterministic_and_the_snapshot_is_unchanged(make_context, make_result, make_ping):
    context = budget_context(make_context, make_result, make_ping)
    original = copy.deepcopy(context.snapshot)

    first = run(context)
    second = run(context)
    third = run(budget_context(make_context, make_result, make_ping))

    assert first == second == third
    assert context.snapshot == original


def test_finding_texts_are_printable_ascii(make_context, make_result):
    texts = [system.OPTIONAL_TOOL_NOTE, system.BUDGET_TITLE]
    for failures in (
        system.GENERAL_FAILURES, system.UNTRUSTED_FAILURES, system.PERMISSION_FAILURES, system.UNAVAILABLE_FAILURES,
    ):
        for code in failures:
            title, cause, note = failures[code]
            texts.append(title)
            texts.append(cause)
            texts.append(note)
    pings = (make_result("ping.gateway", S.FAILED, issues=(("command_output_limit_exceeded", None),)),)
    for finding in run(make_context(pings=pings)).findings:
        texts.append(finding.title)
        texts.append(finding.description)
    for text in texts:
        for character in text:
            assert 32 <= ord(character) < 127, text


def test_both_lookup_families_stopped_by_the_time_budget_cite_the_status_once(make_context, make_result):
    lookup = make_result("dns.addresses:example.com", S.FAILED, issues=(
        ("time_budget_interrupted", "ipv4"), ("time_budget_exhausted", "ipv6"),
    ))

    execution = run(make_context(dns_addresses=(lookup,), time_budget_seconds=8.0, time_budget_exhausted=True))

    finding = findings_of(execution, "SYS_005")[0]
    assert finding.evidence[2:] == (
        Evidence("dns.addresses", "collection_status", "failed", "example.com"),
        Evidence("dns.addresses", "ipv4.issue_code", "time_budget_interrupted", "example.com"),
        Evidence("dns.addresses", "ipv6.issue_code", "time_budget_exhausted", "example.com"),
    )
    assert "Parts stopped while running: 1. Parts not started: 1." in finding.description


def test_partial_part_with_two_causes_is_named_once(make_context, make_result):
    issues = (
        ("command_execution_failed", "routes"), ("parsing_failed", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    )
    result = make_result("routing", S.PARTIAL, RoutingSnapshot(hostname="host"), issues)

    execution = run(make_context(routing=result))

    assert finding_ids(execution) == [
        "SYS_001.1.command_execution_failed", "SYS_001.1.parsing_failed", "SYS_006.1.partial",
    ]
    assert "incomplete or unavailable: routes, interface, ip_address, gateway." in execution.findings[2].description
