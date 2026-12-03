"""Unit tests for the analysis rule execution engine (phase 15.3).

The rules below are test rules only; production rules come in later phases.
"""

import copy
import importlib
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.context import (
    build_analysis_context, is_field_usable, is_usable, ping_result,
)
from network_diagnostic.diagnostic_analysis.engine import RuleDefinition, RuleExecutionResult, execute_rules
from network_diagnostic.diagnostic_analysis.evidence import (
    address_lookup_evidence, interface_statistics_evidence, ping_evidence, snapshot_evidence,
)
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationStatus, Evidence, RuleEvaluation, RuleResult, Severity,
)
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult, DnsQueryResult
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatistics, InterfaceStatisticsReport, LocalIpConfiguration,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.snapshot.models import CollectionIssue, CollectionResult, DiagnosticSnapshot
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, CollectionStatus

S = CollectionStatus
E = EvaluationStatus
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"


# --- Snapshot builders -------------------------------------------------------------


def build_result(operation_id, status, value=None, issues=(), target=None):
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


def ping(target, loss):
    received = 4
    status = PacketLossStatus.NO_LOSS
    reachable = True
    if loss == 100.0:
        received = 0
        status = PacketLossStatus.TOTAL_LOSS
        reachable = False
    value = PingResult(
        target=target, execution_status=ExecutionStatus.COMPLETED, packets_sent=4, packets_received=received,
        packet_loss_percent=loss, reachable=reachable, packet_loss_status=status,
    )
    return build_result("ping." + target, S.COMPLETED, value, target=target)


def family_result(version, addresses, code=None):
    if code is not None:
        return AddressFamilyResult(family=version, execution_status=ExecutionStatus.FAILED, error_code=code)
    return AddressFamilyResult(family=version, execution_status=ExecutionStatus.COMPLETED, addresses=list(addresses))


def lookup(hostname, ipv4, ipv6, ipv4_code=None, ipv6_code=None):
    families = (family_result(4, ipv4, ipv4_code), family_result(6, ipv6, ipv6_code))
    issues = []
    if ipv4_code is not None:
        issues.append((ipv4_code, "ipv4"))
    if ipv6_code is not None:
        issues.append((ipv6_code, "ipv6"))
    if len(issues) == 2:
        return build_result("dns.addresses:" + hostname, S.FAILED, issues=tuple(issues), target=hostname)
    status = S.COMPLETED
    execution_status = ExecutionStatus.COMPLETED
    if issues:
        status = S.PARTIAL
        execution_status = ExecutionStatus.FAILED
    ipv4_addresses = []
    if ipv4_code is None:
        ipv4_addresses = list(ipv4)
    ipv6_addresses = []
    if ipv6_code is None:
        ipv6_addresses = list(ipv6)
    value = DnsAddressResult(
        hostname=hostname, execution_status=execution_status, ipv4_addresses=ipv4_addresses,
        ipv6_addresses=ipv6_addresses, ipv4=families[0], ipv6=families[1],
    )
    return build_result("dns.addresses:" + hostname, status, value, tuple(issues), target=hostname)


def statistics(*interfaces):
    report = InterfaceStatisticsReport(interfaces=list(interfaces))
    return build_result("interface_statistics", S.COMPLETED, report)


def link(index, name, lower_up):
    # administrative_up and lower_up come from one flags list: both or neither.
    administrative_up = True
    if lower_up is None:
        administrative_up = None
    return InterfaceStatistics(
        interface_index=index, interface_name=name, operational_state="UP", administrative_up=administrative_up,
        lower_up=lower_up,
    )


def snapshot_values(**changes):
    values = {
        "schema_version": 1,
        "snapshot_id": SNAPSHOT_ID,
        "started_at": T0,
        "finished_at": T0 + timedelta(seconds=5),
        "duration_seconds": 5.0,
        "routing": build_result("routing", S.COMPLETED, RoutingSnapshot(
            hostname="host", interface="eth0", ip_address="192.0.2.10", gateway="192.0.2.1",
            routes=["default via 192.0.2.1 dev eth0"],
        )),
        "interfaces": build_result("interfaces", S.UNAVAILABLE, issues=(("command_not_found", None),)),
        "listening_sockets": build_result("listening_sockets", S.NOT_COLLECTED, issues=(("not_requested", None),)),
        "pings": (ping("gateway", 100.0), ping("internet", 0.0)),
        "dns_query": build_result(
            "dns.query", S.COMPLETED,
            DnsQueryResult(hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=True,
                           ip_address="192.0.2.80"),
            target="example.com",
        ),
        "dns_latency": build_result(
            "dns.latency", S.NOT_COLLECTED, issues=(("not_requested", None),), target="example.com",
        ),
        "dns_addresses": (lookup("example.com", ["192.0.2.80"], []), lookup("example.org", [], ["2001:db8::80"])),
        "interface_statistics": statistics(link(1, "eth0", True), link(2, "wlan0", False)),
    }
    values.update(changes)
    return values


def make_context(**changes):
    return build_analysis_context(DiagnosticSnapshot(**snapshot_values(**changes)))


# --- Test rules ----------------------------------------------------------------------


def find_evidence(items, field):
    for item in items:
        if item.field == field:
            return item
    raise AssertionError(field)


def evaluate_gateway_loss(context):
    """One untargeted evaluation: total loss to the gateway."""
    rule_id = "test.gateway_loss"
    result = ping_result(context, "gateway")
    if result is None:
        return RuleResult(evaluations=(RuleEvaluation(rule_id, E.NOT_APPLICABLE, reason="Gateway ping was not requested."),))
    if not is_usable(result):
        return RuleResult(evaluations=(RuleEvaluation(rule_id, E.INSUFFICIENT_DATA, reason="Gateway ping is unavailable."),))
    loss = find_evidence(ping_evidence(result), "packet_loss_percent")
    if loss.value != 100.0:
        return RuleResult(evaluations=(RuleEvaluation(rule_id, E.NOT_MATCHED),))
    finding = DiagnosticFinding(
        "gateway-loss", rule_id, "test", Severity.ERROR, "Gateway does not answer",
        "All ping packets to the gateway were lost.", (loss,),
    )
    return RuleResult(evaluations=(RuleEvaluation(rule_id, E.MATCHED),), findings=(finding,))


def evaluate_link_down(context):
    """One evaluation per interface; a finding for each interface without carrier."""
    rule_id = "test.link_down"
    result = context.snapshot.interface_statistics
    if result is None:
        return RuleResult(evaluations=(RuleEvaluation(rule_id, E.NOT_APPLICABLE, reason="Not collected."),))
    if not is_usable(result):
        return RuleResult(evaluations=(RuleEvaluation(rule_id, E.INSUFFICIENT_DATA, reason="Statistics unavailable."),))
    items = interface_statistics_evidence(result)
    evaluations = []
    findings = []
    for interface in result.value.interfaces:
        name = interface.interface_name
        if interface.lower_up is None:
            evaluations.append(RuleEvaluation(rule_id, E.INSUFFICIENT_DATA, name, "Carrier was not reported."))
            continue
        if interface.lower_up:
            evaluations.append(RuleEvaluation(rule_id, E.NOT_MATCHED, name))
            continue
        evidence = None
        for item in items:
            if item.field == "lower_up" and item.target == name:
                evidence = item
        evaluations.append(RuleEvaluation(rule_id, E.MATCHED, name))
        findings.append(DiagnosticFinding(
            "link-down-" + name, rule_id, "test", Severity.WARNING, "No carrier",
            "The interface reports no carrier.", (evidence,), name,
        ))
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def evaluate_address_families(context):
    """One evaluation per hostname and address family; an empty family matches."""
    rule_id = "test.empty_family"
    evaluations = []
    findings = []
    for result in context.snapshot.dns_addresses:
        hostname = result.target
        for family in ("ipv4", "ipv6"):
            target = hostname + "/" + family
            if not is_field_usable(result, family):
                evaluations.append(RuleEvaluation(rule_id, E.INSUFFICIENT_DATA, target, "Lookup did not complete."))
                continue
            items = address_lookup_evidence(result)
            count = None
            for item in items:
                if item.field == family + ".address_count":
                    count = item
            if count.value > 0:
                evaluations.append(RuleEvaluation(rule_id, E.NOT_MATCHED, target))
                continue
            evaluations.append(RuleEvaluation(rule_id, E.MATCHED, target))
            findings.append(DiagnosticFinding(
                "empty-" + hostname + "-" + family, rule_id, "test", Severity.INFO, "No addresses",
                "The lookup returned no addresses of this family.", (count,), target,
            ))
    if not evaluations:
        return RuleResult(evaluations=(RuleEvaluation(rule_id, E.NOT_APPLICABLE, reason="No lookups requested."),))
    return RuleResult(evaluations=tuple(evaluations), findings=tuple(findings))


def evaluate_not_applicable(context):
    return RuleResult(evaluations=(RuleEvaluation("test.not_applicable", E.NOT_APPLICABLE, reason="Never applies."),))


GATEWAY_LOSS = RuleDefinition("test.gateway_loss", evaluate_gateway_loss)
LINK_DOWN = RuleDefinition("test.link_down", evaluate_link_down)
EMPTY_FAMILY = RuleDefinition("test.empty_family", evaluate_address_families)
NOT_APPLICABLE = RuleDefinition("test.not_applicable", evaluate_not_applicable)
ALL_RULES = (GATEWAY_LOSS, LINK_DOWN, EMPTY_FAMILY, NOT_APPLICABLE)


def statuses_of(execution):
    found = []
    for evaluation in execution.evaluations:
        found.append((evaluation.rule_id, evaluation.target, evaluation.status))
    return found


def finding_ids_of(execution):
    found = []
    for finding in execution.findings:
        found.append(finding.finding_id)
    return found


# --- Normal execution ----------------------------------------------------------------


def test_empty_rule_set_gives_empty_results_not_a_healthy_network():
    context = make_context()

    execution = execute_rules(context, ())

    assert execution == RuleExecutionResult(snapshot_id=SNAPSHOT_ID)
    assert execution.rule_ids == ()


def test_single_rule_with_a_finding():
    execution = execute_rules(make_context(), (GATEWAY_LOSS,))

    assert execution.rule_ids == ("test.gateway_loss",)
    assert statuses_of(execution) == [("test.gateway_loss", None, E.MATCHED)]
    assert execution.findings[0].evidence == (
        Evidence("ping.gateway", "packet_loss_percent", 100.0, "gateway", "%"),
    )


def test_rules_run_in_the_given_order_and_keep_their_result_order():
    execution = execute_rules(make_context(), ALL_RULES)

    assert execution.rule_ids == ("test.gateway_loss", "test.link_down", "test.empty_family", "test.not_applicable")
    assert statuses_of(execution) == [
        ("test.gateway_loss", None, E.MATCHED),
        ("test.link_down", "eth0", E.NOT_MATCHED),
        ("test.link_down", "wlan0", E.MATCHED),
        ("test.empty_family", "example.com/ipv4", E.NOT_MATCHED),
        ("test.empty_family", "example.com/ipv6", E.MATCHED),
        ("test.empty_family", "example.org/ipv4", E.MATCHED),
        ("test.empty_family", "example.org/ipv6", E.NOT_MATCHED),
        ("test.not_applicable", None, E.NOT_APPLICABLE),
    ]
    assert finding_ids_of(execution) == [
        "gateway-loss", "link-down-wlan0", "empty-example.com-ipv6", "empty-example.org-ipv4",
    ]


def test_reversed_rule_order_reverses_the_results():
    reversed_rules = (NOT_APPLICABLE, EMPTY_FAMILY, LINK_DOWN, GATEWAY_LOSS)

    execution = execute_rules(make_context(), reversed_rules)

    assert execution.rule_ids == ("test.not_applicable", "test.empty_family", "test.link_down", "test.gateway_loss")
    assert finding_ids_of(execution)[0] == "empty-example.com-ipv6"


def test_every_evaluation_status_is_kept():
    context = make_context(
        pings=(ping("internet", 0.0),),
        interface_statistics=statistics(link(1, "eth0", True), link(2, "wlan0", False), link(3, "eth1", None)),
    )
    execution = execute_rules(context, ALL_RULES)
    seen = []
    for evaluation in execution.evaluations:
        if evaluation.status not in seen:
            seen.append(evaluation.status)

    for status in EvaluationStatus:
        assert status in seen
    # The gateway ping was not requested: NOT_APPLICABLE, not a working gateway.
    assert statuses_of(execution)[0] == ("test.gateway_loss", None, E.NOT_APPLICABLE)


def test_missing_data_is_reported_and_does_not_stop_other_rules():
    context = make_context(
        pings=(build_result("ping.gateway", S.UNAVAILABLE, issues=(("command_not_found", None),), target="gateway"),),
        interface_statistics=build_result("interface_statistics", S.TIMEOUT, issues=(("command_timeout", None),)),
    )

    execution = execute_rules(context, ALL_RULES)

    assert statuses_of(execution)[:2] == [
        ("test.gateway_loss", None, E.INSUFFICIENT_DATA),
        ("test.link_down", None, E.INSUFFICIENT_DATA),
    ]
    assert execution.rule_ids == ("test.gateway_loss", "test.link_down", "test.empty_family", "test.not_applicable")
    assert execution.evaluations[0].reason == "Gateway ping is unavailable."


def test_usable_partial_results_are_evaluated_per_family():
    context = make_context(dns_addresses=(lookup("example.com", ["192.0.2.80"], [], ipv6_code="command_timeout"),))

    execution = execute_rules(context, (EMPTY_FAMILY,))

    assert statuses_of(execution) == [
        ("test.empty_family", "example.com/ipv4", E.NOT_MATCHED),
        ("test.empty_family", "example.com/ipv6", E.INSUFFICIENT_DATA),
    ]
    assert execution.findings == ()


def test_several_findings_and_targets_of_one_rule():
    context = make_context(interface_statistics=statistics(link(1, "eth0", False), link(2, "eth1", False)))

    execution = execute_rules(context, (LINK_DOWN,))

    assert finding_ids_of(execution) == ["link-down-eth0", "link-down-eth1"]
    assert execution.findings[1].target == "eth1"
    assert execution.findings[1].evidence[0].target == "eth1"


def test_repeated_execution_is_deterministic_and_leaves_the_snapshot_unchanged():
    context = make_context()
    original = copy.deepcopy(context.snapshot)

    first = execute_rules(context, ALL_RULES)
    second = execute_rules(context, ALL_RULES)
    third = execute_rules(make_context(), ALL_RULES)

    assert first == second == third
    assert context.snapshot == original


# --- Invalid definitions and results -------------------------------------------------


@pytest.mark.parametrize(("rules", "message"), [
    ([GATEWAY_LOSS], "rules must be a tuple of RuleDefinition items"),
    ((evaluate_gateway_loss,), "rules must be a tuple of RuleDefinition items"),
    ((GATEWAY_LOSS, GATEWAY_LOSS), "duplicate rule_id: test.gateway_loss"),
    ((GATEWAY_LOSS, RuleDefinition("test.gateway_loss", evaluate_link_down)), "duplicate rule_id: test.gateway_loss"),
])
def test_invalid_rule_tuples_are_rejected_before_any_rule_runs(rules, message):
    evaluate = Mock(side_effect=AssertionError("must not run"))
    first = RuleDefinition("test.first", evaluate)

    with pytest.raises(ValueError) as caught:
        if type(rules) is tuple:
            execute_rules(make_context(), (first,) + rules)
        else:
            execute_rules(make_context(), rules)

    assert str(caught.value) == message
    evaluate.assert_not_called()


@pytest.mark.parametrize(("rule_id", "evaluate"), [
    ("bad id", evaluate_gateway_loss), ("", evaluate_gateway_loss), (None, evaluate_gateway_loss),
    ("test.rule", "evaluate_gateway_loss"), ("test.rule", None),
])
def test_invalid_rule_definitions_are_rejected(rule_id, evaluate):
    with pytest.raises(ValueError):
        RuleDefinition(rule_id, evaluate)


@pytest.mark.parametrize("context", [None, "context", DiagnosticSnapshot])
def test_execute_rules_requires_an_analysis_context(context):
    with pytest.raises(ValueError) as caught:
        execute_rules(context, ())

    assert str(caught.value) == "context must be an AnalysisContext"


def test_editing_a_detached_view_cannot_invalidate_the_context():
    context = make_context()
    expected = execute_rules(context, ALL_RULES)
    view = context.snapshot
    view.duration_seconds = -1.0

    assert execute_rules(context, ALL_RULES) == expected


def returns_list(context):
    return [RuleEvaluation("test.bad", E.NOT_MATCHED)]


def returns_none(context):
    return None


def returns_evaluation(context):
    return RuleEvaluation("test.bad", E.NOT_MATCHED)


def returns_nothing_evaluated(context):
    return RuleResult(evaluations=())


def returns_other_rule_id(context):
    return RuleResult(evaluations=(RuleEvaluation("test.other", E.NOT_MATCHED),))


def returns_finding_of_other_rule(context):
    return RuleResult(
        evaluations=(RuleEvaluation("test.bad", E.MATCHED), RuleEvaluation("test.other", E.MATCHED)),
        findings=(
            DiagnosticFinding("f-1", "test.bad", "test", Severity.INFO, "Title", "Text.", (real_loss(),)),
            DiagnosticFinding("f-2", "test.other", "test", Severity.INFO, "Title", "Text.", (real_loss(),)),
        ),
    )


def real_loss():
    return Evidence("ping.gateway", "packet_loss_percent", 100.0, "gateway", "%")


def finding_with(evidence):
    return RuleResult(
        evaluations=(RuleEvaluation("test.bad", E.MATCHED),),
        findings=(DiagnosticFinding("f-1", "test.bad", "test", Severity.ERROR, "Title", "Text.", (evidence,)),),
    )


def returns_fabricated_value(context):
    return finding_with(Evidence("ping.gateway", "packet_loss_percent", 50.0, "gateway", "%"))


def returns_misaligned_target(context):
    # A real value of the gateway ping, attributed to another target.
    return finding_with(Evidence("ping.gateway", "packet_loss_percent", 100.0, "internet", "%"))


def returns_wrong_value_type(context):
    return finding_with(Evidence("ping.gateway", "packet_loss_percent", 100, "gateway", "%"))


def returns_invented_field(context):
    return finding_with(Evidence("ping.gateway", "gateway_down", True, "gateway"))


def returns_invented_operation(context):
    return finding_with(Evidence("ping.router", "packet_loss_percent", 100.0, "gateway", "%"))


def returns_wrong_unit(context):
    return finding_with(Evidence("ping.gateway", "packet_loss_percent", 100.0, "gateway", "ratio"))


def returns_evidence_of_uncollected_operation(context):
    return finding_with(Evidence("listening_sockets", "socket_count", 0))


@pytest.mark.parametrize(("evaluate", "message"), [
    (returns_list, "rule test.bad must return a RuleResult"),
    (returns_none, "rule test.bad must return a RuleResult"),
    (returns_evaluation, "rule test.bad must return a RuleResult"),
    (returns_nothing_evaluated, "rule test.bad returned no evaluation"),
    (returns_other_rule_id, "rule test.bad returned an evaluation of rule test.other"),
    (returns_finding_of_other_rule, "rule test.bad returned an evaluation of rule test.other"),
    (returns_fabricated_value, "rule test.bad returned evidence that is not from the snapshot"),
    (returns_misaligned_target, "rule test.bad returned evidence that is not from the snapshot"),
    (returns_wrong_value_type, "rule test.bad returned evidence that is not from the snapshot"),
    (returns_invented_field, "rule test.bad returned evidence that is not from the snapshot"),
    (returns_invented_operation, "rule test.bad returned evidence that is not from the snapshot"),
    (returns_wrong_unit, "rule test.bad returned evidence that is not from the snapshot"),
    (returns_evidence_of_uncollected_operation, "rule test.bad returned evidence that is not from the snapshot"),
])
def test_invalid_rule_results_stop_execution_instead_of_becoming_results(evaluate, message):
    later = Mock(side_effect=AssertionError("must not run"))
    rules = (GATEWAY_LOSS, RuleDefinition("test.bad", evaluate), RuleDefinition("test.later", later))

    with pytest.raises(ValueError) as caught:
        execute_rules(make_context(), rules)

    assert str(caught.value) == message
    later.assert_not_called()


def finding_only_of_other_rule(context):
    return RuleResult(
        evaluations=(RuleEvaluation("test.other", E.MATCHED),),
        findings=(DiagnosticFinding("f-1", "test.other", "test", Severity.INFO, "Title", "Text.", (real_loss(),)),),
    )


def test_finding_of_another_rule_is_rejected():
    rule = RuleDefinition("test.bad", finding_only_of_other_rule)

    with pytest.raises(ValueError) as caught:
        execute_rules(make_context(), (rule,))

    assert str(caught.value) == "rule test.bad returned an evaluation of rule test.other"


def repeats_gateway_finding_id(context):
    return finding_with_id("gateway-loss")


def finding_with_id(finding_id):
    return RuleResult(
        evaluations=(RuleEvaluation("test.repeat", E.MATCHED),),
        findings=(DiagnosticFinding(finding_id, "test.repeat", "test", Severity.INFO, "Title", "Text.", (real_loss(),)),),
    )


def test_finding_ids_are_unique_across_rules():
    rules = (GATEWAY_LOSS, RuleDefinition("test.repeat", repeats_gateway_finding_id))

    with pytest.raises(ValueError) as caught:
        execute_rules(make_context(), rules)

    assert str(caught.value) == "rule test.repeat repeated finding_id gateway-loss"


def conflicting_evaluations(context):
    return RuleResult(evaluations=(
        RuleEvaluation("test.bad", E.MATCHED, "eth0"), RuleEvaluation("test.bad", E.NOT_MATCHED, "eth0"),
    ))


def finding_for_not_matched(context):
    return RuleResult(
        evaluations=(RuleEvaluation("test.bad", E.NOT_MATCHED),),
        findings=(DiagnosticFinding("f-1", "test.bad", "test", Severity.INFO, "Title", "Text.", (real_loss(),)),),
    )


def finding_for_insufficient_data(context):
    return RuleResult(
        evaluations=(RuleEvaluation("test.bad", E.INSUFFICIENT_DATA, reason="Missing."),),
        findings=(DiagnosticFinding("f-1", "test.bad", "test", Severity.INFO, "Title", "Text.", (real_loss(),)),),
    )


def finding_for_other_target(context):
    return RuleResult(
        evaluations=(RuleEvaluation("test.bad", E.MATCHED, "eth0"), RuleEvaluation("test.bad", E.NOT_MATCHED, "wlan0")),
        findings=(
            DiagnosticFinding("f-1", "test.bad", "test", Severity.INFO, "Title", "Text.", (real_loss(),), "wlan0"),
        ),
    )


@pytest.mark.parametrize("evaluate", [
    conflicting_evaluations, finding_for_not_matched, finding_for_insufficient_data, finding_for_other_target,
])
def test_rule_raising_an_invalid_result_model_stops_execution(evaluate):
    later = Mock(side_effect=AssertionError("must not run"))
    rules = (RuleDefinition("test.bad", evaluate), RuleDefinition("test.later", later))

    with pytest.raises(ValueError):
        execute_rules(make_context(), rules)

    later.assert_not_called()


def raises_unexpectedly(context):
    raise KeyError("missing observation key")


def test_unexpected_rule_exception_propagates_unchanged():
    rules = (GATEWAY_LOSS, RuleDefinition("test.broken", raises_unexpectedly))

    with pytest.raises(KeyError) as caught:
        execute_rules(make_context(), rules)

    assert caught.value.args == ("missing observation key",)


def mutates_snapshot(context):
    context.snapshot.pings[0].value.packet_loss_percent = 0.0
    return RuleResult(evaluations=(RuleEvaluation("test.mutating", E.NOT_MATCHED),))


def test_rule_that_modifies_the_snapshot_is_rejected():
    context = make_context()
    before = context.snapshot
    later = Mock()
    rules = (RuleDefinition("test.mutating", mutates_snapshot), RuleDefinition("test.later", later))

    with pytest.raises(ValueError) as caught:
        execute_rules(context, rules)

    assert str(caught.value) == "rule test.mutating modified the snapshot"
    assert context.snapshot == before
    later.assert_not_called()


def test_rule_exception_preserves_the_original_failure_and_snapshot():
    context = make_context()
    before = context.snapshot
    failure = RuntimeError("rule failed")

    def change_then_raise(working):
        working.snapshot.pings[0].value.packet_loss_percent = 0.0
        raise failure

    with pytest.raises(RuntimeError) as caught:
        execute_rules(context, (RuleDefinition("test.raising", change_then_raise),))

    assert caught.value is failure
    assert context.snapshot == before


def test_later_rule_cannot_change_its_input_by_editing_an_earlier_rules_snapshot():
    saved = []
    context = make_context()
    before = context.snapshot

    def retain(working):
        saved.append(working.snapshot)
        return RuleResult(evaluations=(RuleEvaluation("test.retain", E.NOT_MATCHED),))

    def edit_retained_snapshot(working):
        saved[0].pings[0].value.packet_loss_percent = -1
        assert working.snapshot == before
        return RuleResult(evaluations=(RuleEvaluation("test.edit", E.NOT_MATCHED),))

    rules = (RuleDefinition("test.retain", retain), RuleDefinition("test.edit", edit_retained_snapshot))
    assert execute_rules(context, rules).rule_ids == ("test.retain", "test.edit")
    assert context.snapshot == before


# --- Snapshot evidence ---------------------------------------------------------------


def test_snapshot_evidence_contains_every_builder_output_in_collection_order():
    context = make_context(
        system_info=SystemInfo(operating_system="Linux", distribution_id="debian"),
        local_addresses=build_result("local_addresses", S.COMPLETED, LocalIpConfiguration()),
        dns_configuration=build_result("dns_configuration", S.UNAVAILABLE, issues=(("file_missing", None),)),
    )

    items = snapshot_evidence(context)

    operations = []
    for item in items:
        if item.operation_id not in operations:
            operations.append(item.operation_id)
    assert operations == [
        "snapshot", "routing", "interfaces", "listening_sockets", "local_addresses", "dns_configuration", "interface_statistics",
        "ping.gateway", "ping.internet",
        "dns.query", "dns.latency", "dns.addresses", "system_info",
    ]
    assert snapshot_evidence(context) == items


def test_snapshot_evidence_leaves_out_sections_the_snapshot_does_not_have():
    items = snapshot_evidence(make_context(interface_statistics=None))

    for item in items:
        assert item.operation_id not in ("local_addresses", "dns_configuration", "interface_statistics", "system_info")


# --- Distribution independence -------------------------------------------------------

DEBIAN = SystemInfo(
    operating_system="Linux", distribution_name="Debian GNU/Linux", distribution_id="debian",
    distribution_version_id="13", kernel_release="6.12.0-1-amd64", architecture="x86_64",
)
RHEL = SystemInfo(
    operating_system="Linux", distribution_name="Red Hat Enterprise Linux", distribution_id="rhel",
    distribution_version_id="9.4", distribution_id_like=("fedora",), kernel_release="5.14.0-427.el9.x86_64",
    architecture="x86_64",
)


def scenario_default():
    return {}


def scenario_without_network_manager():
    return {"interfaces": build_result("interfaces", S.UNAVAILABLE, issues=(("command_not_found", None),))}


def scenario_failed_dns():
    return {
        "dns_query": build_result("dns.query", S.FAILED, issues=(("dns_no_response", None),), target="example.com"),
        "dns_addresses": (
            lookup("example.com", [], [], ipv4_code="command_execution_failed", ipv6_code="command_execution_failed"),
        ),
    }


def scenario_without_ipv4():
    return {"dns_addresses": (lookup("example.org", [], ["2001:db8::80"], ipv4_code="command_timeout"),)}


def scenario_without_ipv6():
    return {"dns_addresses": (lookup("example.com", ["192.0.2.80"], [], ipv6_code="command_permission_denied"),)}


def scenario_partial_results():
    routing = build_result("routing", S.PARTIAL, RoutingSnapshot(routes=["default via 192.0.2.1 dev eth0"],
                           interface="eth0", gateway="192.0.2.1"), (("command_not_found", "hostname"),))
    return {
        "routing": routing,
        "pings": (build_result("ping.gateway", S.TIMEOUT, issues=(("command_timeout", None),), target="gateway"),),
        "interface_statistics": statistics(link(1, "eth0", None)),
    }


def network_results(execution):
    found = []
    for evaluation in execution.evaluations:
        found.append((evaluation.rule_id, evaluation.target, evaluation.status, evaluation.reason))
    for finding in execution.findings:
        found.append((finding.finding_id, finding.target, finding.evidence))
    return found


@pytest.mark.parametrize("scenario", [
    scenario_default, scenario_without_network_manager, scenario_failed_dns, scenario_without_ipv4,
    scenario_without_ipv6, scenario_partial_results,
])
def test_results_do_not_depend_on_the_distribution(scenario):
    debian = execute_rules(make_context(system_info=DEBIAN, **scenario()), ALL_RULES)
    rhel = execute_rules(make_context(system_info=RHEL, **scenario()), ALL_RULES)
    unknown = execute_rules(make_context(**scenario()), ALL_RULES)

    assert debian.rule_ids == rhel.rule_ids == unknown.rule_ids
    assert network_results(debian) == network_results(rhel) == network_results(unknown)


def test_failed_lookups_are_insufficient_data_not_empty_answers():
    execution = execute_rules(make_context(**scenario_failed_dns()), (EMPTY_FAMILY,))

    assert statuses_of(execution) == [
        ("test.empty_family", "example.com/ipv4", E.INSUFFICIENT_DATA),
        ("test.empty_family", "example.com/ipv6", E.INSUFFICIENT_DATA),
    ]


def test_unknown_carrier_is_insufficient_data_for_that_interface_only():
    execution = execute_rules(make_context(**scenario_partial_results()), (GATEWAY_LOSS, LINK_DOWN))

    assert statuses_of(execution) == [
        ("test.gateway_loss", None, E.INSUFFICIENT_DATA),
        ("test.link_down", "eth0", E.INSUFFICIENT_DATA),
    ]


# --- Import -------------------------------------------------------------------------


def test_importing_the_engine_runs_nothing(subprocess_run, system_command, capsys):
    with patch.dict(sys.modules):
        for name in list(sys.modules):
            if name.startswith("network_diagnostic"):
                del sys.modules[name]
        importlib.import_module("network_diagnostic.diagnostic_analysis.engine")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    subprocess_run.assert_not_called()
    system_command.assert_not_called()
