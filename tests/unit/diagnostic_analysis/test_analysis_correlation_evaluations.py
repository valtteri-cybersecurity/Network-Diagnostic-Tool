"""CorrelationEvaluation, its AnalysisReport checks and the decisions the pipeline really records."""

from dataclasses import FrozenInstanceError, replace

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.models import (
    MAX_CORRELATION_EVALUATIONS, MAX_CORRELATION_FINDINGS, WITHHELD_REASON_CODES, AnalysisReport,
    CorrelationDecision, CorrelationEvaluation, CorrelationReasonCode,
)
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult, DnsLatencyResult, DnsQueryResult
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus

S = CollectionStatus
D = CorrelationDecision
R = CorrelationReasonCode
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"
DEFAULT = "default via 192.0.2.1 dev eth0"


# ---------------------------------------------------------------------------
# CorrelationEvaluation: enum contract
# ---------------------------------------------------------------------------

def test_decision_members_and_values_are_exact():
    members = {}
    for member in D:
        members[member.name] = member.value
    assert members == {"FORMED": "formed", "WITHHELD": "withheld", "NOT_EVALUATED": "not_evaluated"}


def test_reason_code_members_and_values_are_exact():
    members = {}
    for member in R:
        members[member.name] = member.value
    assert members == {
        "INPUT_FINDINGS_ABSENT": "input_findings_absent",
        "INCOMPLETE_INVENTORY": "incomplete_inventory",
        "AMBIGUOUS_INPUT": "ambiguous_input",
        "CONTRADICTORY_EVIDENCE": "contradictory_evidence",
        "COUNTER_EVIDENCE": "counter_evidence",
        "TARGET_MISMATCH": "target_mismatch",
        "EVIDENCE_MISMATCH": "evidence_mismatch",
    }


def test_withheld_reason_codes_are_every_code_except_input_findings_absent():
    assert WITHHELD_REASON_CODES == (
        R.INCOMPLETE_INVENTORY, R.AMBIGUOUS_INPUT, R.CONTRADICTORY_EVIDENCE, R.COUNTER_EVIDENCE,
        R.TARGET_MISMATCH, R.EVIDENCE_MISMATCH,
    )


def test_limits_are_documented_values():
    assert MAX_CORRELATION_FINDINGS == 8
    assert MAX_CORRELATION_EVALUATIONS == 64


# ---------------------------------------------------------------------------
# CorrelationEvaluation: validation matrix (decision x reason code x finding_ids)
# ---------------------------------------------------------------------------

# Documented contract: FORMED has no reason code and needs finding_ids; NOT_EVALUATED has the
# input_findings_absent reason code and may have no finding_ids; WITHHELD has one of the six
# other reason codes and needs finding_ids.
VALID_COMBINATIONS = (
    (D.FORMED, None, True),
    (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, True),
    (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, False),
    (D.WITHHELD, R.INCOMPLETE_INVENTORY, True),
    (D.WITHHELD, R.AMBIGUOUS_INPUT, True),
    (D.WITHHELD, R.CONTRADICTORY_EVIDENCE, True),
    (D.WITHHELD, R.COUNTER_EVIDENCE, True),
    (D.WITHHELD, R.TARGET_MISMATCH, True),
    (D.WITHHELD, R.EVIDENCE_MISMATCH, True),
)


def matrix_cases():
    """Every decision x every reason code (and None) x with and without finding_ids."""
    cases = []
    reasons = [None]
    for reason in R:
        reasons.append(reason)
    for decision in D:
        for reason in reasons:
            for with_ids in (True, False):
                valid = (decision, reason, with_ids) in VALID_COMBINATIONS
                cases.append((decision, reason, with_ids, valid))
    return cases


def finding_ids_for(with_ids):
    if with_ids:
        return ("ROUTE_001.ipv4", "IFACE_001.2")
    return ()


def test_matrix_covers_every_combination_once():
    cases = matrix_cases()
    assert len(cases) == 3 * 8 * 2
    valid_count = 0
    for case in cases:
        if case[3]:
            valid_count += 1
    assert valid_count == len(VALID_COMBINATIONS)


@pytest.mark.parametrize("decision, reason, with_ids, valid", matrix_cases())
def test_decision_reason_and_finding_ids_matrix(decision, reason, with_ids, valid):
    ids = finding_ids_for(with_ids)
    if valid:
        evaluation = CorrelationEvaluation("CORR_001.ipv4", decision, reason, ids)
        assert evaluation.correlation_id == "CORR_001.ipv4"
        assert evaluation.decision is decision
        assert evaluation.reason_code is reason
        assert evaluation.finding_ids == ids
    else:
        with pytest.raises(ValueError):
            CorrelationEvaluation("CORR_001.ipv4", decision, reason, ids)


@pytest.mark.parametrize("decision, reason, message", [
    (D.FORMED, R.EVIDENCE_MISMATCH, "a formed correlation must not have a reason_code"),
    (D.NOT_EVALUATED, None, "a correlation that was not evaluated needs the input_findings_absent reason_code"),
    (D.NOT_EVALUATED, R.TARGET_MISMATCH, "a correlation that was not evaluated needs the input_findings_absent reason_code"),
    (D.WITHHELD, None, "a withheld correlation needs a withheld reason_code"),
    (D.WITHHELD, R.INPUT_FINDINGS_ABSENT, "a withheld correlation needs a withheld reason_code"),
])
def test_invalid_reason_code_messages(decision, reason, message):
    with pytest.raises(ValueError) as caught:
        CorrelationEvaluation("CORR_001.ipv4", decision, reason, ("ROUTE_001.ipv4",))
    assert str(caught.value) == message


def test_formed_and_withheld_without_finding_ids_have_specific_messages():
    with pytest.raises(ValueError) as formed:
        CorrelationEvaluation("CORR_001.ipv4", D.FORMED, None, ())
    assert str(formed.value) == "a formed correlation needs finding_ids"
    with pytest.raises(ValueError) as withheld:
        CorrelationEvaluation("CORR_001.ipv4", D.WITHHELD, R.AMBIGUOUS_INPUT, ())
    assert str(withheld.value) == "a withheld correlation needs finding_ids"


def test_default_reason_code_and_finding_ids_are_empty():
    evaluation = CorrelationEvaluation("CORR_001.ipv4", D.FORMED, finding_ids=("A.1",))
    assert evaluation.reason_code is None
    not_evaluated = CorrelationEvaluation("CORR_001.ipv4", D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT)
    assert not_evaluated.finding_ids == ()


class NotAnEnum:
    value = "formed"


@pytest.mark.parametrize("correlation_id", [None, 1, b"CORR_001", ["CORR_001"], "", "A" * 129, "CORR 001", "CORR/001", "CORR_ä"])
def test_correlation_id_must_be_a_bounded_ascii_identifier(correlation_id):
    with pytest.raises(ValueError):
        CorrelationEvaluation(correlation_id, D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT)


def test_correlation_id_accepts_the_identifier_characters_and_maximum_length():
    CorrelationEvaluation("A" * 128, D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT)
    CorrelationEvaluation("CORR_004.google.com:x-1", D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT)


@pytest.mark.parametrize("decision", ["formed", 1, None, NotAnEnum(), R.TARGET_MISMATCH])
def test_decision_must_be_a_decision_member(decision):
    with pytest.raises(ValueError) as caught:
        CorrelationEvaluation("CORR_001.ipv4", decision, R.INPUT_FINDINGS_ABSENT)
    assert str(caught.value) == "decision must be a CorrelationDecision member"


@pytest.mark.parametrize("reason", ["input_findings_absent", 1, NotAnEnum(), D.WITHHELD])
def test_reason_code_must_be_a_reason_code_member_or_none(reason):
    with pytest.raises(ValueError) as caught:
        CorrelationEvaluation("CORR_001.ipv4", D.WITHHELD, reason, ("ROUTE_001.ipv4",))
    assert str(caught.value) == "reason_code must be a CorrelationReasonCode member"


@pytest.mark.parametrize("finding_ids", [
    ["ROUTE_001.ipv4"], "ROUTE_001.ipv4", None, (1,), (None,), ("",), ("bad id",), ("A.1", "A.1"),
])
def test_finding_ids_must_be_a_tuple_of_unique_identifiers(finding_ids):
    with pytest.raises(ValueError):
        CorrelationEvaluation("CORR_001.ipv4", D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, finding_ids)


def numbered_ids(count):
    ids = []
    for number in range(count):
        ids.append("F_" + str(number))
    return tuple(ids)


@pytest.mark.parametrize("decision, reason", [
    (D.FORMED, None), (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT), (D.WITHHELD, R.COUNTER_EVIDENCE),
])
def test_finding_ids_accept_the_maximum_and_reject_one_more(decision, reason):
    ids = numbered_ids(MAX_CORRELATION_FINDINGS)
    assert CorrelationEvaluation("CORR_X", decision, reason, ids).finding_ids == ids
    with pytest.raises(ValueError) as caught:
        CorrelationEvaluation("CORR_X", decision, reason, numbered_ids(MAX_CORRELATION_FINDINGS + 1))
    assert str(caught.value) == "finding_ids must have at most 8 entries"


def test_correlation_evaluation_is_frozen():
    evaluation = CorrelationEvaluation("CORR_001.ipv4", D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT)
    with pytest.raises(FrozenInstanceError):
        evaluation.decision = D.FORMED
    with pytest.raises(FrozenInstanceError):
        evaluation.finding_ids = ("A.1",)
    with pytest.raises(FrozenInstanceError):
        evaluation.extra = 1


def test_correlation_evaluation_compares_by_value_and_is_hashable():
    first = CorrelationEvaluation("CORR_001.ipv4", D.FORMED, None, ("A.1", "B.1"))
    second = CorrelationEvaluation("CORR_001.ipv4", D.FORMED, None, ("A.1", "B.1"))
    other = CorrelationEvaluation("CORR_001.ipv4", D.FORMED, None, ("B.1", "A.1"))
    assert first == second
    assert first != other
    assert hash(first) == hash(second)


# ---------------------------------------------------------------------------
# Snapshot builders for the pipeline tests (own copies; test files do not import each other)
# ---------------------------------------------------------------------------

def link(index, name, admin, lower=False):
    return InterfaceStatistics(
        interface_index=index, interface_name=name, administrative_up=admin, lower_up=lower, operational_state="DOWN",
    )


def links(make_result, *interfaces, rejected=0):
    value = InterfaceStatisticsReport(interfaces=list(interfaces), rejected_interface_count=rejected)
    if rejected:
        return make_result("interface_statistics", S.PARTIAL, value, (("parsing_failed", "interfaces"),))
    return make_result("interface_statistics", S.COMPLETED, value)


def addresses(make_result, *interfaces):
    return make_result("local_addresses", S.COMPLETED, LocalIpConfiguration(interfaces=list(interfaces)))


def loopback(index=1, name="lo", family=4, address="127.0.0.1"):
    prefix = 8
    if family == 6:
        prefix = 128
    return InterfaceAddresses(index, name, [LocalAddress(family, address, prefix, "host")])


def route(make_result, rows, interface="eth0", gateway="192.0.2.1"):
    value = RoutingSnapshot(routes=list(rows), interface=interface, gateway=gateway)
    return make_result("routing", S.COMPLETED, value)


def silent(make_ping, target, address_family=None):
    return make_ping(
        target, received=0, loss=100.0, reachable=False, loss_status=PacketLossStatus.TOTAL_LOSS,
        address_family=address_family,
    )


def lossy(make_ping, target, errors=1):
    return make_ping(target, sent=3, received=2, loss=33.33, icmp_errors=errors, loss_status=PacketLossStatus.PARTIAL_LOSS)


def query(make_result, name="example.com", resolved=False):
    address = None
    if resolved:
        address = "192.0.2.20"
    value = DnsQueryResult(hostname=name, execution_status=ExecutionStatus.COMPLETED, resolved=resolved, ip_address=address)
    return make_result("dns.query", S.COMPLETED, value, target=name)


def dig(make_result, response, name="example.com", resolved=False, answer_count=0):
    if response == "dns_no_response":
        return make_result("dns.latency", S.FAILED, issues=((response, None),), target=name)
    value = DnsLatencyResult(
        hostname=name, execution_status=ExecutionStatus.COMPLETED, dns_status=response,
        resolved=resolved, answer_count=answer_count,
    )
    return make_result("dns.latency", S.COMPLETED, value, target=name)


def lookup(make_result, name, ipv4, ipv6, partial=False):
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


def decisions(report):
    """The recorded evaluations as {correlation_id: (decision, reason_code, finding_ids)}."""
    found = {}
    for evaluation in report.correlation_evaluations:
        found[evaluation.correlation_id] = (evaluation.decision, evaluation.reason_code, evaluation.finding_ids)
    return found


def withheld_limitations(report):
    """The limitations written by withheld correlations (the ruleset adds general ones)."""
    found = []
    for limitation in report.limitations:
        if " was withheld " in limitation:
            found.append(limitation)
    return tuple(found)


def analyze(context):
    return analyze_snapshot(context.snapshot)


# ---------------------------------------------------------------------------
# Real decisions through analyze_snapshot: order, count and determinism
# ---------------------------------------------------------------------------

def test_every_candidate_has_exactly_one_evaluation_in_fixed_order(make_context):
    report = analyze(make_context())

    identifiers = []
    for evaluation in report.correlation_evaluations:
        identifiers.append(evaluation.correlation_id)
    assert identifiers == [
        "CORR_001.ipv4", "CORR_002.localhost", "CORR_003.name_lookup",
        "CORR_004.localhost", "CORR_004.gateway", "CORR_004.internet", "CORR_004.google.com",
    ]
    assert report.conclusions == ()


def test_evaluations_are_deterministic_across_runs(make_context, make_result, make_ping):
    scenario = {
        "interface_statistics": links(make_result, link(1, "lo", False), link(2, "eth0", True)),
        "local_addresses": addresses(make_result, loopback(), InterfaceAddresses(2, "eth0", [])),
        "dns_query": query(make_result), "dns_latency": dig(make_result, "SERVFAIL"),
        "pings": (lossy(make_ping, "google.com"), lossy(make_ping, "internet"), silent(make_ping, "localhost", address_family=4)),
    }
    context = make_context(**scenario)
    first = analyze(context)
    for _ in range(3):
        assert analyze(context).correlation_evaluations == first.correlation_evaluations
    assert analyze(make_context(**scenario)).correlation_evaluations == first.correlation_evaluations


def test_all_four_correlations_formed_have_literal_finding_ids(make_context, make_result, make_ping):
    report = analyze(make_context(
        interface_statistics=links(make_result, link(1, "lo", False), link(2, "eth0", True)),
        local_addresses=addresses(make_result, loopback(), InterfaceAddresses(2, "eth0", [])),
        dns_query=query(make_result), dns_latency=dig(make_result, "SERVFAIL"),
        pings=(lossy(make_ping, "google.com"), lossy(make_ping, "internet"), silent(make_ping, "localhost", address_family=4)),
    ))

    assert report.correlation_evaluations == (
        CorrelationEvaluation("CORR_001.ipv4", D.FORMED, None, ("ROUTE_001.ipv4", "IFACE_001.2")),
        CorrelationEvaluation("CORR_002.localhost", D.FORMED, None, ("IFACE_003.1", "NET_001.localhost")),
        CorrelationEvaluation("CORR_003.name_lookup", D.FORMED, None, ("DNS_001.query", "DNS_006.latency")),
        CorrelationEvaluation("CORR_004.localhost", D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ()),
        CorrelationEvaluation("CORR_004.gateway", D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ()),
        CorrelationEvaluation("CORR_004.internet", D.FORMED, None, ("NET_006.internet", "NET_009.internet")),
        CorrelationEvaluation("CORR_004.google.com", D.FORMED, None, ("NET_006.google.com", "NET_009.google.com")),
    )
    assert len(report.conclusions) == 5
    assert withheld_limitations(report) == ()


# ---------------------------------------------------------------------------
# CORR_001
# ---------------------------------------------------------------------------

def corr_001_report(make_context, make_result, rows=(DEFAULT,), summary="eth0", lower=False, address_section=None):
    changes = {
        "routing": route(make_result, rows, summary, "192.0.2.1"),
        "interface_statistics": links(make_result, link(2, "eth0", True, lower)),
    }
    if address_section is not None:
        changes["local_addresses"] = address_section
    return analyze(make_context(**changes))


def test_corr_001_formed(make_context, make_result):
    report = corr_001_report(make_context, make_result)
    assert decisions(report)["CORR_001.ipv4"] == (D.FORMED, None, ("ROUTE_001.ipv4", "IFACE_001.2"))


def test_corr_001_not_evaluated_without_a_default_route_finding(make_context, make_result):
    changes = {"routing": route(make_result, (), None, None), "interface_statistics": links(make_result, link(2, "eth0", True))}
    report = analyze(make_context(**changes))
    assert decisions(report)["CORR_001.ipv4"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ())


def test_corr_001_not_evaluated_when_the_route_interface_has_no_link_finding(make_context, make_result):
    report = corr_001_report(make_context, make_result, lower=True)
    assert decisions(report)["CORR_001.ipv4"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("ROUTE_001.ipv4",))
    assert report.conclusions == ()
    assert withheld_limitations(report) == ()


@pytest.mark.parametrize("rows, summary, address_mode, reason", [
    ((DEFAULT, "default nhid 3"), "eth0", None, R.INCOMPLETE_INVENTORY),
    ((DEFAULT, "default dev eth1"), "eth0", None, R.AMBIGUOUS_INPUT),
    ((DEFAULT + " dead",), "eth0", None, R.EVIDENCE_MISMATCH),
    ((DEFAULT,), "eth1", None, R.EVIDENCE_MISMATCH),
    ((DEFAULT,), "eth0", "other_inventory", R.CONTRADICTORY_EVIDENCE),
])
def test_corr_001_withheld_names_the_first_failed_check(make_context, make_result, rows, summary, address_mode, reason):
    address_section = None
    if address_mode == "other_inventory":
        address_section = addresses(make_result, loopback())
    report = corr_001_report(make_context, make_result, rows, summary, address_section=address_section)

    assert decisions(report)["CORR_001.ipv4"] == (D.WITHHELD, reason, ("ROUTE_001.ipv4", "IFACE_001.2"))
    assert report.conclusions == ()
    assert withheld_limitations(report) == (
        "CORR_001 was withheld because the route or interface evidence was incomplete or inconsistent.",
    )


# ---------------------------------------------------------------------------
# CORR_002
# ---------------------------------------------------------------------------

def corr_002_report(make_context, make_result, make_ping, address_section, link_section=None):
    if link_section is None:
        link_section = links(make_result, link(1, "lo", False))
    return analyze(make_context(
        interface_statistics=link_section, local_addresses=address_section, pings=(silent(make_ping, "localhost", address_family=4),),
    ))


def test_corr_002_formed(make_context, make_result, make_ping):
    report = corr_002_report(make_context, make_result, make_ping, addresses(make_result, loopback()))
    assert decisions(report)["CORR_002.localhost"] == (D.FORMED, None, ("IFACE_003.1", "NET_001.localhost"))


def test_corr_002_not_evaluated_without_the_ping_finding(make_context, make_result, make_ping):
    report = analyze(make_context(
        interface_statistics=links(make_result, link(1, "lo", False)),
        local_addresses=addresses(make_result, loopback()), pings=(make_ping("localhost"),),
    ))
    assert decisions(report)["CORR_002.localhost"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("IFACE_003.1",))


def test_corr_002_not_evaluated_without_the_link_finding(make_context, make_result, make_ping):
    report = analyze(make_context(
        interface_statistics=links(make_result, link(1, "lo", True)),
        local_addresses=addresses(make_result, loopback()), pings=(silent(make_ping, "localhost", address_family=4),),
    ))
    assert decisions(report)["CORR_002.localhost"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("NET_001.localhost",))


def test_corr_002_not_evaluated_without_either_finding(make_context):
    report = analyze(make_context())
    assert decisions(report)["CORR_002.localhost"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ())


def test_corr_002_withheld_incomplete_without_the_address_inventory(make_context, make_result, make_ping):
    report = corr_002_report(make_context, make_result, make_ping, None)
    assert decisions(report)["CORR_002.localhost"] == (
        D.WITHHELD, R.INCOMPLETE_INVENTORY, ("IFACE_003.1", "NET_001.localhost"),
    )
    assert withheld_limitations(report) == (
        "CORR_002 was withheld because the IPv4 loopback probe and link could not be tied to the same address.",
    )


def test_corr_002_withheld_incomplete_with_a_partial_link_inventory(make_context, make_result, make_ping):
    report = corr_002_report(
        make_context, make_result, make_ping, addresses(make_result, loopback()),
        links(make_result, link(1, "lo", False), rejected=1),
    )
    assert decisions(report)["CORR_002.localhost"][1] is R.INCOMPLETE_INVENTORY


@pytest.mark.parametrize("mode", ["same_address_twice", "lo_twice"])
def test_corr_002_withheld_ambiguous_loopback_identity(make_context, make_result, make_ping, mode):
    if mode == "same_address_twice":
        section = addresses(make_result, loopback(), loopback(2, "eth0"))
    else:
        section = addresses(make_result, loopback(), loopback(2, "lo", address="127.0.0.2"))
    report = corr_002_report(make_context, make_result, make_ping, section)
    assert decisions(report)["CORR_002.localhost"] == (
        D.WITHHELD, R.AMBIGUOUS_INPUT, ("IFACE_003.1", "NET_001.localhost"),
    )


@pytest.mark.parametrize("mode", ["other_name", "other_index", "ipv6_only", "other_ipv4", "link_index_differs"])
def test_corr_002_withheld_target_mismatch(make_context, make_result, make_ping, mode):
    link_section = None
    section = addresses(make_result, loopback())
    if mode == "other_name":
        section = addresses(make_result, loopback(name="eth0"))
    elif mode == "other_index":
        section = addresses(make_result, loopback(index=2))
    elif mode == "ipv6_only":
        section = addresses(make_result, loopback(family=6, address="::ffff:127.0.0.1"))
    elif mode == "other_ipv4":
        section = addresses(make_result, loopback(address="127.0.0.2"))
    else:
        link_section = links(make_result, link(7, "lo", False))
        section = addresses(make_result, loopback(index=1))
    report = corr_002_report(make_context, make_result, make_ping, section, link_section)
    reasons = decisions(report)["CORR_002.localhost"]
    assert reasons[0] is D.WITHHELD
    assert reasons[1] is R.TARGET_MISMATCH
    assert len(reasons[2]) == 2


# ---------------------------------------------------------------------------
# CORR_003
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("response, finding_id", [
    ("dns_no_response", "DNS_002.latency"), ("NXDOMAIN", "DNS_005.latency"),
    ("SERVFAIL", "DNS_006.latency"), ("REFUSED", "DNS_007.latency"),
])
def test_corr_003_formed(make_context, make_result, response, finding_id):
    report = analyze(make_context(dns_query=query(make_result), dns_latency=dig(make_result, response)))
    assert decisions(report)["CORR_003.name_lookup"] == (D.FORMED, None, ("DNS_001.query", finding_id))


def test_corr_003_not_evaluated_variants(make_context, make_result):
    neither = analyze(make_context())
    assert decisions(neither)["CORR_003.name_lookup"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ())

    only_response = analyze(make_context(dns_query=query(make_result, resolved=True), dns_latency=dig(make_result, "NXDOMAIN")))
    assert decisions(only_response)["CORR_003.name_lookup"] == (
        D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("DNS_005.latency",),
    )

    only_query = analyze(make_context(dns_query=query(make_result), dns_latency=dig(make_result, "NOERROR")))
    assert decisions(only_query)["CORR_003.name_lookup"] == (
        D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("DNS_001.query",),
    )


@pytest.mark.parametrize("response, name, finding_id", [
    ("REFUSED", "other.example", "DNS_007.latency"), ("SERVFAIL", "other.example", "DNS_006.latency"),
])
def test_corr_003_withheld_target_mismatch(make_context, make_result, response, name, finding_id):
    report = analyze(make_context(dns_query=query(make_result), dns_latency=dig(make_result, response, name=name)))
    assert decisions(report)["CORR_003.name_lookup"] == (D.WITHHELD, R.TARGET_MISMATCH, ("DNS_001.query", finding_id))
    assert withheld_limitations(report) == (
        "CORR_003 was withheld because the lookup names or reported outcomes did not agree.",
    )


@pytest.mark.parametrize("mode", ["resolved", "answer_count", "unknown_answer_count", "mixed_failure"])
def test_corr_003_withheld_evidence_mismatch_on_the_response(make_context, make_result, mode):
    dig_result = dig(make_result, "SERVFAIL", resolved=True)
    expected_id = "DNS_006.latency"
    if mode == "answer_count":
        dig_result = dig(make_result, "NXDOMAIN", answer_count=1)
        expected_id = "DNS_005.latency"
    elif mode == "unknown_answer_count":
        dig_result = dig(make_result, "NXDOMAIN", answer_count=None)
        expected_id = "DNS_005.latency"
    elif mode == "mixed_failure":
        dig_result = make_result("dns.latency", S.FAILED, issues=(
            ("dns_no_response", None), ("command_execution_failed", None),
        ))
        expected_id = "DNS_002.latency"
    report = analyze(make_context(dns_query=query(make_result), dns_latency=dig_result))
    assert decisions(report)["CORR_003.name_lookup"] == (D.WITHHELD, R.EVIDENCE_MISMATCH, ("DNS_001.query", expected_id))


@pytest.mark.parametrize("target", ["192.0.2.10", "2001:db8::10", "999.1.2.3"])
def test_corr_003_withheld_evidence_mismatch_when_the_name_is_not_a_lookup_name(make_context, make_result, target):
    report = analyze(make_context(
        dns_query=query(make_result, target), dns_latency=dig(make_result, "NXDOMAIN", target),
    ))
    assert decisions(report)["CORR_003.name_lookup"] == (D.WITHHELD, R.EVIDENCE_MISMATCH, ("DNS_001.query", "DNS_005.latency"))


@pytest.mark.parametrize("mode", ["ipv4", "ipv6", "partial_ipv4"])
def test_corr_003_withheld_counter_evidence_when_the_same_name_has_an_address(make_context, make_result, mode):
    if mode == "ipv4":
        lookups = (lookup(make_result, "example.com", ("192.0.2.20",), ()),)
    elif mode == "ipv6":
        lookups = (lookup(make_result, "example.com", (), ("2001:db8::20",)),)
    else:
        lookups = (lookup(make_result, "example.com", ("192.0.2.20",), (), partial=True),)
    report = analyze(make_context(
        dns_query=query(make_result), dns_latency=dig(make_result, "NXDOMAIN"), dns_addresses=lookups,
    ))
    assert decisions(report)["CORR_003.name_lookup"] == (D.WITHHELD, R.COUNTER_EVIDENCE, ("DNS_001.query", "DNS_005.latency"))


def test_corr_003_only_one_response_finding_can_exist_for_one_dig_result(make_context, make_result):
    # CONTRADICTORY_EVIDENCE needs two of DNS_002/005/006/007 for one dns.latency result. One dig
    # result has exactly one outcome, so the rules never produce two of them for a valid snapshot.
    for response in ("dns_no_response", "NXDOMAIN", "SERVFAIL", "REFUSED"):
        report = analyze(make_context(dns_query=query(make_result), dns_latency=dig(make_result, response)))
        assert decisions(report)["CORR_003.name_lookup"][0] is D.FORMED
        count = 0
        for finding in report.findings:
            if finding.rule_id in ("DNS_002", "DNS_005", "DNS_006", "DNS_007"):
                count += 1
        assert count == 1


# ---------------------------------------------------------------------------
# CORR_004
# ---------------------------------------------------------------------------

def test_corr_004_formed_per_target(make_context, make_ping):
    report = analyze(make_context(pings=(lossy(make_ping, "gateway"),)))
    found = decisions(report)
    assert found["CORR_004.gateway"] == (D.FORMED, None, ("NET_006.gateway", "NET_009.gateway"))
    assert found["CORR_004.localhost"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ())
    assert found["CORR_004.internet"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ())
    assert found["CORR_004.google.com"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ())


def test_corr_004_not_evaluated_keeps_the_present_finding(make_context, make_ping):
    report = analyze(make_context(pings=(lossy(make_ping, "internet", errors=None), make_ping("google.com", icmp_errors=1))))
    found = decisions(report)
    assert found["CORR_004.internet"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("NET_006.internet",))
    assert found["CORR_004.google.com"] == (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("NET_009.google.com",))
    assert report.conclusions == ()
    assert withheld_limitations(report) == ()


def test_corr_004_withheld_cannot_arise_from_one_ping_result(make_context, make_ping):
    # NET_006 and NET_009 cite the same ping result, so they always carry identical evidence for the
    # same target; every ping target produces only FORMED or NOT_EVALUATED through the pipeline.
    report = analyze(make_context(pings=(
        lossy(make_ping, "internet", errors=1), lossy(make_ping, "gateway", errors=5), silent(make_ping, "localhost", address_family=4),
    )))
    for evaluation in report.correlation_evaluations:
        assert evaluation.decision is not D.WITHHELD or not evaluation.correlation_id.startswith("CORR_004")


# ---------------------------------------------------------------------------
# AnalysisReport checks
# ---------------------------------------------------------------------------

def internet_report(make_context, make_ping):
    """A real report with the findings and the conclusion of CORR_004.internet."""
    report = analyze(make_context(pings=(lossy(make_ping, "internet"),)))
    assert len(report.conclusions) == 1
    return report


def not_evaluated(correlation_id):
    return CorrelationEvaluation(correlation_id, D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT)


def bare_report(evaluations):
    return AnalysisReport(SNAPSHOT_ID, "1.0.0", correlation_evaluations=evaluations)


def test_empty_correlation_evaluations_are_accepted_with_conclusions(make_context, make_ping):
    base = internet_report(make_context, make_ping)
    report = replace(base, correlation_evaluations=())
    assert report.correlation_evaluations == ()
    assert len(report.conclusions) == 1
    assert bare_report(()).correlation_evaluations == ()


def test_default_correlation_evaluations_are_empty():
    assert AnalysisReport(SNAPSHOT_ID, "1.0.0").correlation_evaluations == ()


def test_maximum_number_of_evaluations_is_accepted_and_one_more_is_rejected():
    evaluations = []
    for number in range(MAX_CORRELATION_EVALUATIONS):
        evaluations.append(not_evaluated("CORR_" + str(number)))
    assert len(bare_report(tuple(evaluations)).correlation_evaluations) == 64
    evaluations.append(not_evaluated("CORR_64"))
    with pytest.raises(ValueError) as caught:
        bare_report(tuple(evaluations))
    assert str(caught.value) == "correlation_evaluations must have at most 64 entries"


@pytest.mark.parametrize("value", [[], "CORR_001", None, {"CORR_001": 1}])
def test_correlation_evaluations_must_be_a_tuple(value):
    with pytest.raises(ValueError) as caught:
        bare_report(value)
    assert str(caught.value) == "correlation_evaluations must be a tuple"


@pytest.mark.parametrize("item", ["CORR_001", None, 1, ("CORR_001",), {"correlation_id": "CORR_001"}])
def test_correlation_evaluations_must_contain_only_evaluations(item):
    with pytest.raises(ValueError) as caught:
        bare_report((not_evaluated("CORR_001"), item))
    assert str(caught.value) == "correlation_evaluations must contain only CorrelationEvaluation items"


def test_duplicate_correlation_id_is_rejected():
    with pytest.raises(ValueError) as caught:
        bare_report((not_evaluated("CORR_001"), not_evaluated("CORR_002"), not_evaluated("CORR_001")))
    assert str(caught.value) == "correlation_id must be unique within a report"


def test_unknown_finding_is_rejected(make_context, make_ping):
    base = internet_report(make_context, make_ping)
    unknown = CorrelationEvaluation("CORR_009.extra", D.WITHHELD, R.AMBIGUOUS_INPUT, ("NET_006.nowhere",))
    with pytest.raises(ValueError) as caught:
        replace(base, correlation_evaluations=base.correlation_evaluations + (unknown,))
    assert str(caught.value) == "a correlation evaluation refers to a finding that is not in the report"


def test_unknown_finding_is_rejected_for_a_report_without_findings():
    unknown = CorrelationEvaluation("CORR_002.localhost", D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT, ("NET_006.x",))
    with pytest.raises(ValueError) as caught:
        bare_report((unknown,))
    assert str(caught.value) == "a correlation evaluation refers to a finding that is not in the report"


def test_formed_evaluation_without_a_conclusion_is_rejected(make_context, make_ping):
    base = internet_report(make_context, make_ping)
    formed = CorrelationEvaluation("CORR_004.internet", D.FORMED, None, ("NET_006.internet", "NET_009.internet"))
    with pytest.raises(ValueError) as caught:
        replace(base, conclusions=(), correlation_evaluations=(formed,))
    assert str(caught.value) == "a formed correlation needs a conclusion with the same id"


@pytest.mark.parametrize("finding_ids", [
    ("NET_009.internet", "NET_006.internet"), ("NET_006.internet",), ("NET_006.internet", "NET_009.internet", "NET_006.x"),
])
def test_formed_evaluation_must_match_the_supporting_findings_of_its_conclusion(make_context, make_ping, finding_ids):
    base = internet_report(make_context, make_ping)
    formed = CorrelationEvaluation("CORR_004.internet", D.FORMED, None, finding_ids)
    if "NET_006.x" in finding_ids:
        expected = "a correlation evaluation refers to a finding that is not in the report"
    else:
        expected = "a formed correlation must have the supporting findings of its conclusion"
    with pytest.raises(ValueError) as caught:
        replace(base, correlation_evaluations=(formed,))
    assert str(caught.value) == expected


@pytest.mark.parametrize("decision, reason", [
    (D.WITHHELD, R.EVIDENCE_MISMATCH), (D.NOT_EVALUATED, R.INPUT_FINDINGS_ABSENT),
])
def test_evaluation_that_was_not_formed_must_not_have_a_conclusion(make_context, make_ping, decision, reason):
    base = internet_report(make_context, make_ping)
    evaluation = CorrelationEvaluation("CORR_004.internet", decision, reason, ("NET_006.internet",))
    with pytest.raises(ValueError) as caught:
        replace(base, correlation_evaluations=(evaluation,))
    assert str(caught.value) == "a correlation that was not formed must not have a conclusion"


def test_conclusion_without_a_formed_evaluation_is_rejected(make_context, make_ping):
    base = internet_report(make_context, make_ping)
    with pytest.raises(ValueError) as caught:
        replace(base, correlation_evaluations=(not_evaluated("CORR_001.ipv4"),))
    assert str(caught.value) == "a conclusion needs a formed correlation evaluation"


def test_consistent_real_report_is_accepted_and_rebuilt_identically(make_context, make_ping):
    base = internet_report(make_context, make_ping)
    assert replace(base) == base
    assert replace(base, correlation_evaluations=tuple(base.correlation_evaluations)) == base


# ---------------------------------------------------------------------------
# rules/routing.py: reason code of missing routes inside a collected result
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("status, code", [
    (S.PARTIAL, "not_requested"), (S.PARTIAL, "unsupported_platform"),
    (S.FAILED, "not_requested"), (S.FAILED, "unsupported_platform"),
    (S.TIMEOUT, "not_requested"), (S.UNAVAILABLE, "unsupported_platform"),
])
def test_not_applicable_routes_issue_cannot_occur_inside_a_collected_result(status, code):
    # routing._missing_routes_code maps a "routes" part that is not requested or not supported to
    # INCOMPLETE_DATA. A valid CollectionResult only allows not_requested on NOT_COLLECTED and
    # unsupported_platform on UNSUPPORTED, and those whole-result availabilities are answered by
    # _missing_routes as NOT_APPLICABLE before the routes part is asked, so that branch is unreachable.
    issue = CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field="routes")
    with pytest.raises(ValueError) as caught:
        CollectionResult(
            operation_id="routing", source=COLLECTION_SOURCES["routing"], target=None, status=status, issues=(issue,),
        )
    assert str(caught.value) == "collection issue code contradicts collection status"
