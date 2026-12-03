"""Structured reason codes of rule evaluations (phase 16.10.2).

The codes are a closed, machine-readable reason next to the human text of an
evaluation. Model tests check the status and code matrix; pipeline tests drive
every production rule through analyze_snapshot with synthetic, validated
snapshots. No command runs and no network is used.
"""

import copy
import dataclasses
from enum import Enum

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis import report_builder
from network_diagnostic.diagnostic_analysis.context import (
    Availability, availability_of_code, availability_reason_code, result_availability,
)
from network_diagnostic.diagnostic_analysis.engine import RuleDefinition
from network_diagnostic.diagnostic_analysis.models import (
    INSUFFICIENT_DATA_REASON_CODES, NOT_APPLICABLE_REASON_CODES, EvaluationReasonCode, EvaluationStatus, RuleEvaluation,
    RuleResult, Severity,
)
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot, build_analysis_report
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_LIMITATIONS, RULESET_VERSION
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
    TrafficCounters,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, PING_TARGETS, CollectionStatus

R = EvaluationReasonCode
E = EvaluationStatus
S = CollectionStatus
A = Availability

ALL_CODE_NAMES = (
    "NOT_REQUESTED", "NOT_PRESENT", "UNSUPPORTED", "NO_SUBJECT",
    "TIME_BUDGET_EXHAUSTED", "TIMEOUT", "SOURCE_UNAVAILABLE", "PERMISSION_DENIED", "DEPENDENCY_UNAVAILABLE",
    "COLLECTION_FAILED", "DNS_NO_RESPONSE", "INCOMPLETE_DATA", "INCONSISTENT_DATA", "UNRECOGNIZED_VALUE",
)
NOT_APPLICABLE_NAMES = ("NOT_REQUESTED", "NOT_PRESENT", "UNSUPPORTED", "NO_SUBJECT")
INSUFFICIENT_DATA_NAMES = (
    "TIME_BUDGET_EXHAUSTED", "TIMEOUT", "SOURCE_UNAVAILABLE", "PERMISSION_DENIED", "DEPENDENCY_UNAVAILABLE",
    "COLLECTION_FAILED", "DNS_NO_RESPONSE", "INCOMPLETE_DATA", "INCONSISTENT_DATA", "UNRECOGNIZED_VALUE",
)
REASON_TEXT = "The data needed by the rule is not available."


def codes_of(names):
    codes = []
    for name in names:
        codes.append(R[name])
    return codes


# --- Enum and constants ------------------------------------------------------------------


def test_enum_has_exactly_the_locked_members_and_values():
    names = []
    for member in R:
        names.append(member.name)
        assert member.value == member.name.lower()
    assert names == list(ALL_CODE_NAMES)


def test_enum_values_are_unique_and_plain_enum_members():
    values = []
    for member in R:
        assert member.value not in values
        values.append(member.value)
        assert isinstance(member, Enum)
        assert not isinstance(member, str)
        assert not isinstance(member, int)


def test_applicability_sets_are_exact_and_disjoint():
    not_applicable = list(NOT_APPLICABLE_REASON_CODES)
    insufficient = list(INSUFFICIENT_DATA_REASON_CODES)
    assert len(not_applicable) == len(NOT_APPLICABLE_NAMES)
    assert len(insufficient) == len(INSUFFICIENT_DATA_NAMES)
    for code in codes_of(NOT_APPLICABLE_NAMES):
        assert code in NOT_APPLICABLE_REASON_CODES
        assert code not in INSUFFICIENT_DATA_REASON_CODES
    for code in codes_of(INSUFFICIENT_DATA_NAMES):
        assert code in INSUFFICIENT_DATA_REASON_CODES
        assert code not in NOT_APPLICABLE_REASON_CODES
    for code in not_applicable + insufficient:
        assert type(code) is R


def test_every_code_belongs_to_exactly_one_set():
    for code in R:
        count = 0
        if code in NOT_APPLICABLE_REASON_CODES:
            count += 1
        if code in INSUFFICIENT_DATA_REASON_CODES:
            count += 1
        assert count == 1


# --- RuleEvaluation matrix ---------------------------------------------------------------


def matrix_cases():
    """(status, reason_code or None, accepted) for every status and every code."""
    cases = []
    for status in E:
        allowed = ()
        if status is E.NOT_APPLICABLE:
            allowed = tuple(NOT_APPLICABLE_REASON_CODES)
        elif status is E.INSUFFICIENT_DATA:
            allowed = tuple(INSUFFICIENT_DATA_REASON_CODES)
        cases.append((status, None, True))
        for code in R:
            cases.append((status, code, code in allowed))
    return cases


def build_with_code(status, code):
    reason = None
    if status is E.NOT_APPLICABLE or status is E.INSUFFICIENT_DATA:
        reason = REASON_TEXT
    return RuleEvaluation("NET_001", status, "ping.localhost", reason, code)


@pytest.mark.parametrize("status, code, accepted", matrix_cases())
def test_status_and_reason_code_matrix(status, code, accepted):
    if accepted:
        evaluation = build_with_code(status, code)
        assert evaluation.status is status
        assert evaluation.reason_code is code
    else:
        with pytest.raises(ValueError):
            build_with_code(status, code)


def test_matrix_covers_every_status_and_code():
    seen = set()
    for status, code, _ in matrix_cases():
        seen.add((status, code))
    assert len(seen) == len(E) * (len(R) + 1)


@pytest.mark.parametrize("status", [E.MATCHED, E.NOT_MATCHED])
def test_matched_and_not_matched_require_no_reason_code(status):
    assert RuleEvaluation("NET_001", status).reason_code is None
    with pytest.raises(ValueError) as caught:
        RuleEvaluation("NET_001", status, None, None, R.NOT_REQUESTED)
    assert "reason" in str(caught.value).lower()


def test_reason_code_defaults_to_none_and_is_the_last_field():
    names = []
    for field in dataclasses.fields(RuleEvaluation):
        names.append(field.name)
    assert names == ["rule_id", "status", "target", "reason", "reason_code"]
    assert RuleEvaluation("NET_001", E.NOT_MATCHED).reason_code is None


@pytest.mark.parametrize("status", [E.NOT_APPLICABLE, E.INSUFFICIENT_DATA])
def test_not_performed_evaluation_may_omit_the_code_but_never_the_reason_text(status):
    assert RuleEvaluation("NET_001", status, None, REASON_TEXT).reason_code is None
    with pytest.raises(ValueError):
        RuleEvaluation("NET_001", status, None, None, R.NOT_REQUESTED)
    with pytest.raises(ValueError):
        RuleEvaluation("NET_001", status, None, None, R.TIMEOUT)


class CodeLikeEnum(Enum):
    TIMEOUT = "timeout"
    NOT_REQUESTED = "not_requested"


def wrong_type_values():
    return [
        "timeout", "not_requested", "TIMEOUT", "", 0, 1, True, False, 1.5, b"timeout", ("timeout",), [R.TIMEOUT],
        {"code": R.TIMEOUT}, CodeLikeEnum.TIMEOUT, CodeLikeEnum.NOT_REQUESTED, A.TIMEOUT, A.NOT_REQUESTED,
        Severity.INFO, E.NOT_APPLICABLE, object(),
    ]


@pytest.mark.parametrize("status", [E.NOT_APPLICABLE, E.INSUFFICIENT_DATA])
def test_reason_code_must_be_exactly_an_evaluation_reason_code(status):
    for value in wrong_type_values():
        with pytest.raises(ValueError):
            RuleEvaluation("NET_001", status, None, REASON_TEXT, value)


@pytest.mark.parametrize("status", [E.MATCHED, E.NOT_MATCHED])
def test_wrong_typed_codes_are_rejected_for_matched_statuses_too(status):
    for value in wrong_type_values():
        with pytest.raises(ValueError):
            RuleEvaluation("NET_001", status, None, None, value)


def test_reason_code_accepts_the_code_given_by_keyword():
    evaluation = RuleEvaluation(
        rule_id="NET_001", status=E.NOT_APPLICABLE, target="ping.localhost", reason=REASON_TEXT,
        reason_code=R.NOT_REQUESTED,
    )
    assert evaluation.reason_code is R.NOT_REQUESTED


def test_evaluation_is_immutable_and_compares_by_code():
    evaluation = RuleEvaluation("NET_001", E.NOT_APPLICABLE, None, REASON_TEXT, R.NOT_REQUESTED)
    with pytest.raises(dataclasses.FrozenInstanceError):
        evaluation.reason_code = R.UNSUPPORTED
    assert evaluation == RuleEvaluation("NET_001", E.NOT_APPLICABLE, None, REASON_TEXT, R.NOT_REQUESTED)
    assert evaluation != RuleEvaluation("NET_001", E.NOT_APPLICABLE, None, REASON_TEXT, R.UNSUPPORTED)
    assert evaluation != RuleEvaluation("NET_001", E.NOT_APPLICABLE, None, REASON_TEXT)
    assert hash(evaluation) == hash(RuleEvaluation("NET_001", E.NOT_APPLICABLE, None, REASON_TEXT, R.NOT_REQUESTED))
    replaced = dataclasses.replace(evaluation, reason_code=R.NO_SUBJECT)
    assert replaced.reason_code is R.NO_SUBJECT
    with pytest.raises(ValueError):
        dataclasses.replace(evaluation, reason_code=R.TIMEOUT)


def test_rule_result_carries_codes_unchanged():
    evaluation = RuleEvaluation("NET_001", E.INSUFFICIENT_DATA, None, REASON_TEXT, R.TIMEOUT)
    result = RuleResult(evaluations=(evaluation,))
    assert result.evaluations[0].reason_code is R.TIMEOUT


# --- Availability and collection issue codes ---------------------------------------------

AVAILABILITY_CODES = {
    A.NOT_PRESENT: R.NOT_PRESENT,
    A.NOT_REQUESTED: R.NOT_REQUESTED,
    A.UNSUPPORTED: R.UNSUPPORTED,
    A.TIME_BUDGET_EXHAUSTED: R.TIME_BUDGET_EXHAUSTED,
    A.TIMEOUT: R.TIMEOUT,
    A.SOURCE_UNAVAILABLE: R.SOURCE_UNAVAILABLE,
    A.PERMISSION_DENIED: R.PERMISSION_DENIED,
    A.DEPENDENCY_UNAVAILABLE: R.DEPENDENCY_UNAVAILABLE,
    A.FAILED: R.COLLECTION_FAILED,
}


@pytest.mark.parametrize("availability", list(A))
def test_availability_reason_code_for_every_availability_member(availability):
    if availability is A.OBSERVED or availability is A.PARTIAL:
        with pytest.raises(ValueError):
            availability_reason_code(availability)
        return
    code = availability_reason_code(availability)
    assert type(code) is R
    assert code is AVAILABILITY_CODES[availability]


def test_availability_mapping_table_names_every_usable_less_member():
    for availability in A:
        if availability is A.OBSERVED or availability is A.PARTIAL:
            assert availability not in AVAILABILITY_CODES
        else:
            assert availability in AVAILABILITY_CODES


def test_same_named_availability_and_code_members_share_their_value():
    for availability, code in AVAILABILITY_CODES.items():
        if availability is not A.FAILED:
            assert availability.name == code.name
            assert availability.value == code.value
    assert AVAILABILITY_CODES[A.FAILED] is R.COLLECTION_FAILED


@pytest.mark.parametrize("value", ["timeout", None, 1, R.TIMEOUT])
def test_availability_reason_code_rejects_a_non_availability(value):
    with pytest.raises((ValueError, KeyError, TypeError)):
        availability_reason_code(value)


def test_every_collection_issue_code_gives_a_valid_evaluation_code():
    seen_codes = set()
    for issue_code in COLLECTION_ISSUE_MESSAGES:
        availability = availability_of_code(issue_code)
        code = availability_reason_code(availability)
        assert type(code) is R
        assert code in NOT_APPLICABLE_REASON_CODES or code in INSUFFICIENT_DATA_REASON_CODES
        seen_codes.add(code)
    assert R.NOT_REQUESTED in seen_codes
    assert R.COLLECTION_FAILED in seen_codes
    assert R.TIME_BUDGET_EXHAUSTED in seen_codes


ISSUE_CODE_EXPECTATIONS = (
    ("not_requested", R.NOT_REQUESTED), ("unsupported_platform", R.UNSUPPORTED),
    ("unsupported_operation", R.UNSUPPORTED), ("command_timeout", R.TIMEOUT),
    ("time_budget_interrupted", R.TIMEOUT), ("time_budget_exhausted", R.TIME_BUDGET_EXHAUSTED),
    ("command_unavailable", R.SOURCE_UNAVAILABLE), ("command_not_found", R.SOURCE_UNAVAILABLE),
    ("command_untrusted", R.SOURCE_UNAVAILABLE), ("file_missing", R.SOURCE_UNAVAILABLE),
    ("command_permission_denied", R.PERMISSION_DENIED), ("file_permission_denied", R.PERMISSION_DENIED),
    ("dependency_unavailable", R.DEPENDENCY_UNAVAILABLE), ("command_failed", R.COLLECTION_FAILED),
    ("parsing_failed", R.COLLECTION_FAILED), ("measurement_failed", R.COLLECTION_FAILED),
    ("invalid_result", R.COLLECTION_FAILED), ("command_execution_failed", R.COLLECTION_FAILED),
    ("file_unsafe", R.COLLECTION_FAILED), ("file_read_failed", R.COLLECTION_FAILED),
)


@pytest.mark.parametrize("issue_code, expected", ISSUE_CODE_EXPECTATIONS)
def test_issue_code_to_evaluation_code_examples(issue_code, expected):
    assert availability_reason_code(availability_of_code(issue_code)) is expected


@pytest.mark.parametrize("status, issue_code", [
    (S.UNAVAILABLE, "time_budget_exhausted"), (S.FAILED, "time_budget_exhausted"),
])
def test_unusable_result_with_only_budget_skipped_issues_reports_the_budget(make_result, status, issue_code):
    result = make_result("routing", status, issues=((issue_code, None),))
    assert result_availability(result) is A.TIME_BUDGET_EXHAUSTED
    assert availability_reason_code(result_availability(result)) is R.TIME_BUDGET_EXHAUSTED


def test_unusable_result_with_attempted_and_skipped_issues_follows_the_attempted_part(make_result):
    failed = make_result("routing", S.FAILED, issues=(("command_failed", None), ("time_budget_exhausted", "routes")))
    permission = make_result(
        "routing", S.FAILED, issues=(("command_permission_denied", None), ("time_budget_exhausted", "routes")),
    )
    missing = make_result(
        "routing", S.UNAVAILABLE, issues=(("command_not_found", None), ("time_budget_exhausted", "routes")),
    )
    assert result_availability(failed) is A.FAILED
    assert result_availability(permission) is A.PERMISSION_DENIED
    assert result_availability(missing) is A.SOURCE_UNAVAILABLE


# --- Scenario snapshots ------------------------------------------------------------------

EXAMPLE_LOOKUP = "dns.addresses:example.com"


def counters():
    return TrafficCounters(bytes=1000, packets=10, errors=0, dropped=0)


def good_link(index, name, admin=True, lower=True, state="UP"):
    return InterfaceStatistics(
        interface_index=index, interface_name=name, operational_state=state, administrative_up=admin,
        lower_up=lower, rx=counters(), tx=counters(), statistics_source="stats64",
    )


def unusable_sections(make_result, status, code, field=None):
    """Every operation of the snapshot is missing for one cause."""
    issues = ((code, field),)
    sections = {
        "routing": make_result("routing", status, issues=issues),
        "interfaces": make_result("interfaces", status, issues=issues),
        "listening_sockets": make_result("listening_sockets", status, issues=issues),
        "local_addresses": make_result("local_addresses", status, issues=issues),
        "dns_configuration": make_result("dns_configuration", status, issues=issues),
        "interface_statistics": make_result("interface_statistics", status, issues=issues),
        "dns_query": make_result("dns.query", status, issues=issues),
        "dns_latency": make_result("dns.latency", status, issues=issues),
    }
    pings = []
    for name in PING_TARGETS:
        pings.append(make_result("ping." + name, status, issues=issues))
    sections["pings"] = tuple(pings)
    sections["dns_addresses"] = (make_result(EXAMPLE_LOOKUP, status, issues=issues),)
    return sections


def scenario_not_requested(make_result, make_ping):
    return unusable_sections(make_result, S.NOT_COLLECTED, "not_requested")


def scenario_missing_sections(make_result, make_ping):
    return {
        "local_addresses": None, "dns_configuration": None, "interface_statistics": None,
        "pings": (), "dns_addresses": (),
    }


def scenario_unsupported(make_result, make_ping):
    return unusable_sections(make_result, S.UNSUPPORTED, "unsupported_platform")


def scenario_timeout(make_result, make_ping):
    return unusable_sections(make_result, S.TIMEOUT, "command_timeout")


def scenario_time_budget(make_result, make_ping):
    sections = unusable_sections(make_result, S.NOT_COLLECTED, "time_budget_exhausted")
    sections["time_budget_seconds"] = 5.0
    sections["time_budget_exhausted"] = True
    return sections


def scenario_failed(make_result, make_ping):
    return unusable_sections(make_result, S.FAILED, "command_failed")


def scenario_permission_denied(make_result, make_ping):
    return unusable_sections(make_result, S.FAILED, "command_permission_denied")


def scenario_source_unavailable(make_result, make_ping):
    return unusable_sections(make_result, S.UNAVAILABLE, "command_not_found")


def scenario_dependency_unavailable(make_result, make_ping):
    return unusable_sections(make_result, S.UNAVAILABLE, "dependency_unavailable")


def scenario_dns_no_response(make_result, make_ping):
    return {"dns_latency": make_result("dns.latency", S.FAILED, issues=(("dns_no_response", None),))}


def scenario_partial_sections(make_result, make_ping):
    routing = RoutingSnapshot(routes=["default via 192.0.2.1 dev eth0"], interface=None, gateway="192.0.2.1")
    family6 = AddressFamilyResult(6, ExecutionStatus.FAILED, error_code="command_timeout")
    family4 = AddressFamilyResult(4, ExecutionStatus.COMPLETED, addresses=["192.0.2.20"])
    lookup = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.FAILED, ipv4_addresses=["192.0.2.20"],
        ipv6_addresses=[], ipv4=family4, ipv6=family6,
    )
    statistics = InterfaceStatisticsReport(interfaces=[good_link(1, "lo"), good_link(2, "eth0")], rejected_interface_count=1)
    local = LocalIpConfiguration(interfaces=[
        InterfaceAddresses(2, "eth0", [LocalAddress(4, "192.0.2.10", 24, "global")], rejected_address_count=1),
    ])
    return {
        "routing": make_result("routing", S.PARTIAL, routing, (("parsing_failed", "interface"),)),
        "dns_addresses": (make_result(EXAMPLE_LOOKUP, S.PARTIAL, lookup, (("command_timeout", "ipv6"),)),),
        "interface_statistics": make_result(
            "interface_statistics", S.PARTIAL, statistics, (("parsing_failed", "interfaces"),),
        ),
        "local_addresses": make_result("local_addresses", S.PARTIAL, local, (("parsing_failed", "addresses"),)),
    }


def scenario_incomplete_values(make_result, make_ping):
    ping = PingResult(
        target="gateway", execution_status=ExecutionStatus.COMPLETED, packets_sent=None, packets_received=None,
        packet_loss_percent=None, reachable=None, packet_loss_status=PacketLossStatus.UNAVAILABLE, icmp_errors=None,
    )
    statistics = InterfaceStatisticsReport(interfaces=[
        InterfaceStatistics(interface_index=1, interface_name="lo", operational_state="UP"),
        InterfaceStatistics(interface_index=2, interface_name="eth0", operational_state="UP"),
    ])
    query = DnsQueryResult(hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=None)
    return {
        "pings": (make_result("ping.gateway", S.COMPLETED, ping),),
        "interface_statistics": make_result("interface_statistics", S.COMPLETED, statistics),
        "dns_query": make_result("dns.query", S.COMPLETED, query),
    }


def scenario_inconsistent_values(make_result, make_ping):
    statistics = InterfaceStatisticsReport(interfaces=[good_link(1, "eth0"), good_link(2, "eth0")])
    routing = RoutingSnapshot(routes=["default via 192.0.2.1 dev eth0", "default nhid 3"], interface="eth1", gateway="192.0.2.1")
    # The counts are valid individually. The reachability summary contradicts the replies.
    ping = make_ping("localhost", sent=3, received=3, loss=0.0, reachable=False)
    return {
        "interface_statistics": make_result("interface_statistics", S.COMPLETED, statistics),
        "routing": make_result("routing", S.COMPLETED, routing),
        "pings": (ping,),
    }


def scenario_unrecognized_values(make_result, make_ping):
    statistics = InterfaceStatisticsReport(interfaces=[good_link(1, "lo", state="SOMETHING"), good_link(2, "eth0")])
    sockets = [
        ListeningSocket(protocol="sctp", state="LISTEN", local_address="192.0.2.10", local_port="80"),
        ListeningSocket(protocol="tcp", state="LISTEN", local_address="*", local_port="22"),
    ]
    return {
        "interface_statistics": make_result("interface_statistics", S.COMPLETED, statistics),
        "listening_sockets": make_result("listening_sockets", S.COMPLETED, sockets),
    }


def scenario_no_subject(make_result, make_ping):
    statistics = InterfaceStatisticsReport(interfaces=[])
    return {
        "interface_statistics": make_result("interface_statistics", S.COMPLETED, statistics),
        "local_addresses": make_result("local_addresses", S.COMPLETED, LocalIpConfiguration(interfaces=[])),
        "routing": make_result("routing", S.COMPLETED, RoutingSnapshot(routes=[], interface=None, gateway=None)),
    }


def scenario_healthy(make_result, make_ping):
    pings = []
    for name in PING_TARGETS:
        pings.append(make_ping(name))
    lookup_value = DnsAddressResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, ipv4_addresses=["192.0.2.80"],
        ipv6_addresses=["2001:db8::80"],
        ipv4=AddressFamilyResult(4, ExecutionStatus.COMPLETED, addresses=["192.0.2.80"]),
        ipv6=AddressFamilyResult(6, ExecutionStatus.COMPLETED, addresses=["2001:db8::80"]),
    )
    statistics = InterfaceStatisticsReport(interfaces=[good_link(1, "lo"), good_link(2, "eth0")])
    configuration = DnsConfiguration(resolv_conf_source="/etc/resolv.conf", nameservers=["192.0.2.53"], search_domains=[])
    latency = DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, dns_status="NOERROR", resolved=True,
        dns_latency_ms=10.0, answer_count=1,
    )
    sockets = [ListeningSocket(protocol="tcp", state="LISTEN", local_address="127.0.0.1", local_port="631")]
    return {
        "pings": tuple(pings),
        "dns_latency": make_result("dns.latency", S.COMPLETED, latency),
        "dns_addresses": (make_result(EXAMPLE_LOOKUP, S.COMPLETED, lookup_value),),
        "dns_configuration": make_result("dns_configuration", S.COMPLETED, configuration),
        "interface_statistics": make_result("interface_statistics", S.COMPLETED, statistics),
        "listening_sockets": make_result("listening_sockets", S.COMPLETED, sockets),
    }


SCENARIOS = {
    "not_requested": scenario_not_requested,
    "missing_sections": scenario_missing_sections,
    "unsupported": scenario_unsupported,
    "timeout": scenario_timeout,
    "time_budget": scenario_time_budget,
    "failed": scenario_failed,
    "permission_denied": scenario_permission_denied,
    "source_unavailable": scenario_source_unavailable,
    "dependency_unavailable": scenario_dependency_unavailable,
    "dns_no_response": scenario_dns_no_response,
    "partial_sections": scenario_partial_sections,
    "incomplete_values": scenario_incomplete_values,
    "inconsistent_values": scenario_inconsistent_values,
    "unrecognized_values": scenario_unrecognized_values,
    "no_subject": scenario_no_subject,
    "healthy": scenario_healthy,
}


def analyze_scenario(name, make_context, make_result, make_ping):
    context = make_context(**SCENARIOS[name](make_result, make_ping))
    original = copy.deepcopy(context.snapshot)
    report = analyze_snapshot(context.snapshot)
    assert context.snapshot == original
    return report


def check_report_codes(report):
    """Every evaluation carries a code of the right set; others carry none."""
    for evaluation in report.evaluations:
        if evaluation.status is E.NOT_APPLICABLE:
            assert type(evaluation.reason_code) is R, evaluation
            assert evaluation.reason_code in NOT_APPLICABLE_REASON_CODES, evaluation
        elif evaluation.status is E.INSUFFICIENT_DATA:
            assert type(evaluation.reason_code) is R, evaluation
            assert evaluation.reason_code in INSUFFICIENT_DATA_REASON_CODES, evaluation
        else:
            assert evaluation.reason_code is None, evaluation


def codes_by_rule(report):
    """{rule_id: {code, ...}} of the not-performed evaluations of a report."""
    table = {}
    for evaluation in report.evaluations:
        if evaluation.reason_code is None:
            continue
        table.setdefault(evaluation.rule_id, set()).add(evaluation.reason_code)
    return table


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_every_evaluation_of_every_production_rule_has_the_right_code(make_context, make_result, make_ping, name):
    report = analyze_scenario(name, make_context, make_result, make_ping)
    assert report.ruleset_version == RULESET_VERSION
    check_report_codes(report)
    rule_ids = set()
    for evaluation in report.evaluations:
        rule_ids.add(evaluation.rule_id)
    for rule in ANALYSIS_RULES:
        assert rule.rule_id in rule_ids


def test_healthy_scenario_has_no_unexpected_codes_for_performed_rules(make_context, make_result, make_ping):
    report = analyze_scenario("healthy", make_context, make_result, make_ping)
    for evaluation in report.evaluations:
        if evaluation.status is E.MATCHED or evaluation.status is E.NOT_MATCHED:
            assert evaluation.reason_code is None


def test_reasons_and_codes_are_given_together(make_context, make_result, make_ping):
    for name in SCENARIOS:
        report = analyze_scenario(name, make_context, make_result, make_ping)
        for evaluation in report.evaluations:
            if evaluation.reason_code is not None:
                assert evaluation.reason is not None
                assert evaluation.status in (E.NOT_APPLICABLE, E.INSUFFICIENT_DATA)


# Codes that each real scenario must produce for a given rule (subset check).
SCENARIO_RULE_CODES = (
    ("not_requested", "NET_001", "NOT_REQUESTED"), ("not_requested", "NET_004", "NOT_REQUESTED"),
    ("not_requested", "DNS_001", "NOT_REQUESTED"), ("not_requested", "DNS_005", "NOT_REQUESTED"),
    ("not_requested", "ROUTE_001", "NOT_REQUESTED"), ("not_requested", "SEC_001", "NOT_REQUESTED"),
    ("not_requested", "LINK_001", "NOT_REQUESTED"), ("not_requested", "IFACE_001", "NOT_REQUESTED"),
    ("not_requested", "DNS_008", "NOT_REQUESTED"),
    ("missing_sections", "NET_001", "NO_SUBJECT"), ("missing_sections", "DNS_008", "NOT_REQUESTED"),
    ("missing_sections", "NET_004", "NOT_PRESENT"),
    ("missing_sections", "LINK_001", "NOT_PRESENT"), ("missing_sections", "IFACE_003", "NOT_PRESENT"),
    ("unsupported", "NET_001", "UNSUPPORTED"), ("unsupported", "DNS_002", "UNSUPPORTED"),
    ("unsupported", "SEC_002", "UNSUPPORTED"), ("unsupported", "LINK_002", "UNSUPPORTED"),
    ("timeout", "NET_001", "TIMEOUT"), ("timeout", "DNS_001", "TIMEOUT"), ("timeout", "DNS_005", "TIMEOUT"),
    ("timeout", "ROUTE_001", "TIMEOUT"), ("timeout", "SEC_003", "TIMEOUT"), ("timeout", "LINK_003", "TIMEOUT"),
    ("time_budget", "NET_001", "TIME_BUDGET_EXHAUSTED"), ("time_budget", "DNS_001", "TIME_BUDGET_EXHAUSTED"),
    ("time_budget", "ROUTE_001", "TIME_BUDGET_EXHAUSTED"), ("time_budget", "SEC_001", "TIME_BUDGET_EXHAUSTED"),
    ("failed", "NET_001", "COLLECTION_FAILED"), ("failed", "DNS_001", "COLLECTION_FAILED"),
    ("failed", "ROUTE_001", "COLLECTION_FAILED"), ("failed", "SEC_001", "COLLECTION_FAILED"),
    ("permission_denied", "NET_001", "PERMISSION_DENIED"), ("permission_denied", "DNS_001", "PERMISSION_DENIED"),
    ("permission_denied", "ROUTE_001", "PERMISSION_DENIED"), ("permission_denied", "SEC_001", "PERMISSION_DENIED"),
    ("source_unavailable", "NET_001", "SOURCE_UNAVAILABLE"), ("source_unavailable", "DNS_001", "SOURCE_UNAVAILABLE"),
    ("source_unavailable", "ROUTE_001", "SOURCE_UNAVAILABLE"), ("source_unavailable", "SEC_001", "SOURCE_UNAVAILABLE"),
    ("dependency_unavailable", "NET_001", "DEPENDENCY_UNAVAILABLE"),
    ("dependency_unavailable", "DNS_001", "DEPENDENCY_UNAVAILABLE"),
    ("dependency_unavailable", "ROUTE_001", "DEPENDENCY_UNAVAILABLE"),
    ("dns_no_response", "DNS_005", "DNS_NO_RESPONSE"),
    ("dns_no_response", "DNS_006", "DNS_NO_RESPONSE"), ("dns_no_response", "DNS_007", "DNS_NO_RESPONSE"),
    ("incomplete_values", "NET_004", "INCOMPLETE_DATA"),
    ("incomplete_values", "IFACE_003", "INCOMPLETE_DATA"),
    ("inconsistent_values", "NET_001", "INCONSISTENT_DATA"),
    ("unrecognized_values", "SEC_001", "UNRECOGNIZED_VALUE"),
    ("no_subject", "LINK_001", "NO_SUBJECT"),
)


@pytest.mark.parametrize("name, rule_id, code_name", SCENARIO_RULE_CODES)
def test_scenario_produces_the_expected_code_for_the_rule(make_context, make_result, make_ping, name, rule_id, code_name):
    report = analyze_scenario(name, make_context, make_result, make_ping)
    table = codes_by_rule(report)
    assert R[code_name] in table.get(rule_id, set())


def test_every_reason_code_is_produced_by_at_least_one_real_scenario(make_context, make_result, make_ping):
    produced = set()
    for name in SCENARIOS:
        report = analyze_scenario(name, make_context, make_result, make_ping)
        for codes in codes_by_rule(report).values():
            for code in codes:
                produced.add(code)
    missing = []
    for code in R:
        if code not in produced:
            missing.append(code.name)
    assert missing == []


def test_every_rule_reports_a_code_in_at_least_one_scenario(make_context, make_result, make_ping):
    seen = set()
    for name in SCENARIOS:
        report = analyze_scenario(name, make_context, make_result, make_ping)
        for rule_id in codes_by_rule(report):
            seen.add(rule_id)
    missing = []
    for rule in ANALYSIS_RULES:
        if rule.rule_id not in seen:
            missing.append(rule.rule_id)
    assert missing == []


# --- dns_no_response ---------------------------------------------------------------------


def test_dns_no_response_is_never_a_generic_collection_failure(make_context, make_result, make_ping):
    report = analyze_scenario("dns_no_response", make_context, make_result, make_ping)
    checked = []
    for evaluation in report.evaluations:
        if evaluation.rule_id not in ("DNS_002", "DNS_005", "DNS_006", "DNS_007"):
            continue
        assert evaluation.target == "dns.latency"
        if evaluation.rule_id == "DNS_002":
            assert evaluation.status is E.MATCHED
            assert evaluation.reason_code is None
        else:
            assert evaluation.status is E.INSUFFICIENT_DATA
            assert evaluation.reason_code is R.DNS_NO_RESPONSE
        checked.append(evaluation.rule_id)
    assert checked == ["DNS_002", "DNS_005", "DNS_006", "DNS_007"]
    dns_findings = []
    for finding in report.findings:
        if finding.rule_id in checked:
            dns_findings.append(finding)
    finding, = dns_findings
    assert finding.finding_id == "DNS_002.latency"
    assert finding.severity is Severity.WARNING
    for evaluation in report.evaluations:
        if evaluation.target == "dns.latency":
            assert evaluation.reason_code is not R.COLLECTION_FAILED


def test_other_dns_failures_on_the_latency_result_stay_collection_failures(make_context, make_result, make_ping):
    context = make_context(dns_latency=make_result("dns.latency", S.FAILED, issues=(("command_failed", None),)))
    report = analyze_snapshot(context.snapshot)
    for evaluation in report.evaluations:
        if evaluation.rule_id in ("DNS_002", "DNS_005", "DNS_006", "DNS_007"):
            assert evaluation.reason_code is R.COLLECTION_FAILED


# --- Determinism and independence of the texts -------------------------------------------


def code_sequence(report):
    sequence = []
    for evaluation in report.evaluations:
        sequence.append((evaluation.rule_id, evaluation.status, evaluation.reason_code))
    return sequence


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_codes_are_deterministic_across_repeated_runs(make_context, make_result, make_ping, name):
    first = analyze_scenario(name, make_context, make_result, make_ping)
    second = analyze_scenario(name, make_context, make_result, make_ping)
    assert first == second
    assert code_sequence(first) == code_sequence(second)


def lookup_scenario(make_result, hostname, status, issue_code):
    return {
        "dns_query": make_result("dns.query", status, issues=((issue_code, None),), target=hostname),
        "dns_latency": make_result("dns.latency", status, issues=((issue_code, None),), target=hostname),
        "dns_addresses": (make_result("dns.addresses:" + hostname, status, issues=((issue_code, None),)),),
    }


@pytest.mark.parametrize("status, issue_code", [
    (S.NOT_COLLECTED, "not_requested"), (S.TIMEOUT, "command_timeout"), (S.FAILED, "command_failed"),
    (S.UNAVAILABLE, "command_not_found"), (S.FAILED, "dns_no_response"),
])
def test_codes_do_not_depend_on_the_target_name_in_the_texts(make_context, make_result, status, issue_code):
    reports = []
    for hostname in ("example.com", "a.b", "very-long-host-name.example.org"):
        context = make_context(**lookup_scenario(make_result, hostname, status, issue_code))
        report = analyze_snapshot(context.snapshot)
        check_report_codes(report)
        reports.append(report)
    reference = code_sequence(reports[0])
    for report in reports:
        assert code_sequence(report) == reference
    texts = set()
    for report in reports:
        for evaluation in report.evaluations:
            if evaluation.rule_id == "DNS_008":
                texts.add(evaluation.target)
    assert len(texts) == 3


def test_reason_texts_stay_plain_ascii_text_next_to_the_codes(make_context, make_result, make_ping):
    for name in SCENARIOS:
        report = analyze_scenario(name, make_context, make_result, make_ping)
        for evaluation in report.evaluations:
            if evaluation.reason is not None:
                assert evaluation.reason.strip() != ""
                assert evaluation.reason.isascii()


# --- Production enforcement --------------------------------------------------------------


def stub_rule(status, code):
    def evaluate(context):
        reason = None
        if status is E.NOT_APPLICABLE or status is E.INSUFFICIENT_DATA:
            reason = REASON_TEXT
        return RuleResult(evaluations=(RuleEvaluation("TEST_001", status, "stub", reason, code),))

    return RuleDefinition("TEST_001", evaluate)


@pytest.mark.parametrize("status", [E.NOT_APPLICABLE, E.INSUFFICIENT_DATA])
def test_analyze_snapshot_rejects_a_not_performed_evaluation_without_a_code(monkeypatch, make_context, status):
    context = make_context()
    monkeypatch.setattr(report_builder, "ANALYSIS_RULES", (stub_rule(status, None),))
    with pytest.raises(ValueError):
        analyze_snapshot(context.snapshot)


@pytest.mark.parametrize("status, code", [
    (E.NOT_APPLICABLE, R.NOT_REQUESTED), (E.NOT_APPLICABLE, R.NO_SUBJECT),
    (E.INSUFFICIENT_DATA, R.TIMEOUT), (E.INSUFFICIENT_DATA, R.INCOMPLETE_DATA),
    (E.NOT_MATCHED, None),
])
def test_analyze_snapshot_accepts_a_stub_rule_that_gives_the_code(monkeypatch, make_context, status, code):
    context = make_context()
    monkeypatch.setattr(report_builder, "ANALYSIS_RULES", (stub_rule(status, code),))
    report = analyze_snapshot(context.snapshot)
    evaluation, = report.evaluations
    assert evaluation.reason_code is code


@pytest.mark.parametrize("status", [E.NOT_APPLICABLE, E.INSUFFICIENT_DATA])
def test_build_analysis_report_does_not_enforce_the_code(make_context, status):
    context = make_context()
    report = build_analysis_report(context, (stub_rule(status, None),), RULESET_VERSION, RULESET_LIMITATIONS)
    evaluation, = report.evaluations
    assert evaluation.reason_code is None


# --- Finding identity and snapshot immutability ------------------------------------------


def rich_snapshot_sections(make_result, make_ping):
    sections = scenario_healthy(make_result, make_ping)
    pings = [
        make_ping("localhost", received=0, loss=100.0, reachable=False, loss_status=PacketLossStatus.TOTAL_LOSS),
        make_ping("gateway"),
        make_ping("internet", sent=3, received=2, loss=33.33, icmp_errors=1, loss_status=PacketLossStatus.PARTIAL_LOSS),
        make_ping("google.com"),
    ]
    sections["pings"] = tuple(pings)
    statistics = InterfaceStatisticsReport(interfaces=[
        good_link(1, "lo", admin=False, lower=False, state="DOWN"), good_link(2, "eth0", lower=False, state="DOWN"),
    ])
    sections["interface_statistics"] = make_result("interface_statistics", S.COMPLETED, statistics)
    sections["local_addresses"] = make_result("local_addresses", S.COMPLETED, LocalIpConfiguration(interfaces=[
        InterfaceAddresses(1, "lo", [LocalAddress(4, "127.0.0.1", 8, "host")]),
        InterfaceAddresses(2, "eth0", [LocalAddress(4, "192.0.2.10", 24, "global")]),
    ]))
    sections["listening_sockets"] = make_result("listening_sockets", S.COMPLETED, [
        ListeningSocket(protocol="tcp", state="LISTEN", local_address="0.0.0.0", local_port="22"),
        ListeningSocket(protocol="udp", state="UNCONN", local_address="192.0.2.10", local_port="68"),
    ])
    query = DnsQueryResult(hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=False)
    sections["dns_query"] = make_result("dns.query", S.COMPLETED, query)
    latency = DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, dns_status="NXDOMAIN", resolved=False,
        answer_count=0,
    )
    sections["dns_latency"] = make_result("dns.latency", S.COMPLETED, latency)
    sections["dns_addresses"] = ()
    return sections


def finding_identity(report):
    identity = []
    for finding in report.findings:
        identity.append((finding.finding_id, finding.rule_id, finding.target, finding.discriminator, finding.severity))
    return identity


def test_finding_identity_and_severities_are_unchanged(make_context, make_result, make_ping):
    context = make_context(**rich_snapshot_sections(make_result, make_ping))
    report = analyze_snapshot(context.snapshot)
    assert finding_identity(report) == EXPECTED_RICH_IDENTITY
    check_report_codes(report)


def test_rich_snapshot_is_not_mutated_and_the_report_is_stable(make_context, make_result, make_ping):
    context = make_context(**rich_snapshot_sections(make_result, make_ping))
    original = copy.deepcopy(context.snapshot)
    first = analyze_snapshot(context.snapshot)
    second = analyze_snapshot(context.snapshot)
    assert context.snapshot == original
    assert first == second
    assert first.ruleset_version == RULESET_VERSION


def test_ruleset_version_is_the_reason_code_release():
    assert RULESET_VERSION == "0.9.0"


EXPECTED_RICH_IDENTITY = [
    ("NET_001.localhost", "NET_001", "ping.localhost", None, Severity.WARNING),
    ("NET_006.internet", "NET_006", "ping.internet", None, Severity.INFO),
    ("NET_009.internet", "NET_009", "ping.internet", None, Severity.INFO),
    ("DNS_001.query", "DNS_001", "dns.query", None, Severity.WARNING),
    ("DNS_005.latency", "DNS_005", "dns.latency", None, Severity.INFO),
    ("SEC_001.1", "SEC_001", "tcp:0.0.0.0:22", None, Severity.INFO),
    ("SEC_003.2", "SEC_003", "udp:192.0.2.10:68", None, Severity.INFO),
    ("IFACE_001.2", "IFACE_001", "eth0", None, Severity.INFO),
    ("IFACE_003.1", "IFACE_003", "lo", None, Severity.INFO),
    ("ROUTE_001.ipv4", "ROUTE_001", "ipv4", None, Severity.INFO),
]
