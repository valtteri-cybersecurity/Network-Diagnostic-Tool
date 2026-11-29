"""Unit tests for LINK_001 to LINK_004 – interface error and drop counters (phase 16.6)."""

import pytest

from network_diagnostic.diagnostic_analysis.engine import RuleDefinition, execute_rules
from network_diagnostic.diagnostic_analysis.evidence import interface_statistics_evidence
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Severity
from network_diagnostic.diagnostic_analysis.rules.statistics import (
    evaluate_rx_drops_observed, evaluate_rx_errors_observed, evaluate_tx_drops_observed,
    evaluate_tx_errors_observed,
)
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatistics, InterfaceStatisticsReport, TrafficCounters,
)
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
MAX_COUNTER = 2**64 - 1
SECTION = "interface_statistics"

# rule id, function, direction, counter name, TrafficCounters keyword
RULES = (
    ("LINK_001", evaluate_rx_errors_observed, "rx", "errors"),
    ("LINK_002", evaluate_tx_errors_observed, "tx", "errors"),
    ("LINK_003", evaluate_rx_drops_observed, "rx", "dropped"),
    ("LINK_004", evaluate_tx_drops_observed, "tx", "dropped"),
)


def counters(**values):
    return TrafficCounters(**values)


def interface(index, name, rx=None, tx=None, source="stats64", invalid=0):
    if rx is None and tx is None:
        source = None
    return InterfaceStatistics(
        interface_index=index, interface_name=name, mtu=1500, operational_state="UP",
        administrative_up=True, lower_up=True, rx=rx, tx=tx, statistics_source=source, invalid_field_count=invalid,
    )


def section(make_result, interfaces, status=S.COMPLETED, issues=(), rejected=0):
    report = InterfaceStatisticsReport(interfaces=list(interfaces), rejected_interface_count=rejected)
    return make_result(SECTION, status, report, issues)


def run_rule(rule, context):
    rule_id, function = rule[0], rule[1]
    return execute_rules(context, (RuleDefinition(rule_id, function),))


def by_target(execution):
    result = {}
    for evaluation in execution.evaluations:
        result[evaluation.target] = evaluation
    return result


def all_counters(value):
    return counters(bytes=10, packets=5, errors=value, dropped=value)


@pytest.mark.parametrize("rule", RULES)
def test_zero_counters_are_not_matched(make_context, make_result, rule):
    eth0 = interface(1, "eth0", all_counters(0), all_counters(0))
    execution = run_rule(rule, make_context(interface_statistics=section(make_result, [eth0])))

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].status is E.NOT_MATCHED
    assert execution.evaluations[0].target == "eth0"
    assert execution.findings == ()


@pytest.mark.parametrize("rule", RULES)
def test_positive_counter_gives_one_info_finding(make_context, make_result, rule):
    rule_id, direction, counter = rule[0], rule[2], rule[3]
    values = {"bytes": 1, "packets": 2, "errors": 0, "dropped": 0}
    values[counter] = 7
    side = counters(**values)
    eth0 = interface(1, "eth0", side, side)
    execution = run_rule(rule, make_context(interface_statistics=section(make_result, [eth0])))

    assert execution.evaluations[0].status is E.MATCHED
    assert len(execution.findings) == 1
    finding = execution.findings[0]
    assert finding.rule_id == rule_id
    assert finding.finding_id == rule_id + ".1"
    assert finding.target == "eth0"
    assert finding.severity is Severity.INFO
    assert "7 packets" in finding.description
    assert "cumulative" in finding.description
    fields = []
    for item in finding.evidence:
        assert item.target == "eth0"
        fields.append(item.field)
    assert fields == [direction + "." + counter, "statistics_source"] or fields == [
        "statistics_source", direction + "." + counter,
    ]
    for item in finding.evidence:
        if item.field == direction + "." + counter:
            assert item.value == 7
            assert item.unit == "packets"


def test_each_rule_reads_only_its_own_counter(make_context, make_result):
    rx = counters(bytes=1, packets=1, errors=3, dropped=0)
    tx = counters(bytes=1, packets=1, errors=0, dropped=4)
    context = make_context(interface_statistics=section(make_result, [interface(1, "eth0", rx, tx)]))

    expected = {"LINK_001": E.MATCHED, "LINK_002": E.NOT_MATCHED, "LINK_003": E.NOT_MATCHED, "LINK_004": E.MATCHED}
    for rule in RULES:
        execution = run_rule(rule, context)
        assert execution.evaluations[0].status is expected[rule[0]]


@pytest.mark.parametrize("rule", RULES)
def test_large_unsigned_64_bit_value(make_context, make_result, rule):
    side = counters(bytes=MAX_COUNTER, packets=MAX_COUNTER, errors=MAX_COUNTER, dropped=MAX_COUNTER)
    eth0 = interface(1, "eth0", side, side)
    execution = run_rule(rule, make_context(interface_statistics=section(make_result, [eth0])))

    assert execution.evaluations[0].status is E.MATCHED
    assert str(MAX_COUNTER) in execution.findings[0].description


@pytest.mark.parametrize("rule", RULES)
def test_stats_source_is_noted_as_32_bit(make_context, make_result, rule):
    eth0 = interface(1, "eth0", all_counters(1), all_counters(1), source="stats")
    execution = run_rule(rule, make_context(interface_statistics=section(make_result, [eth0])))

    assert "32-bit" in execution.findings[0].description
    sources = []
    for item in execution.findings[0].evidence:
        if item.field == "statistics_source":
            sources.append(item.value)
    assert sources == ["stats"]


@pytest.mark.parametrize("rule", RULES)
def test_missing_counter_is_insufficient_not_zero(make_context, make_result, rule):
    partial = counters(bytes=1, packets=1)
    eth0 = interface(1, "eth0", partial, partial, invalid=0)
    execution = run_rule(rule, make_context(interface_statistics=section(make_result, [eth0])))

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].target == "eth0"
    assert execution.findings == ()


@pytest.mark.parametrize("rule", RULES)
def test_interface_without_counters_is_insufficient(make_context, make_result, rule):
    execution = run_rule(rule, make_context(interface_statistics=section(make_result, [interface(1, "lo")])))

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.findings == ()


@pytest.mark.parametrize("rule", RULES)
def test_partial_result_uses_usable_interfaces(make_context, make_result, rule):
    broken = counters(bytes=1, packets=1, errors=None, dropped=None)
    good = all_counters(2)
    interfaces = [interface(1, "eth0", broken, broken, invalid=2), interface(2, "wlan0", good, good)]
    result = section(make_result, interfaces, S.PARTIAL, (("parsing_failed", "fields"),))
    execution = run_rule(rule, make_context(interface_statistics=result))

    evaluations = by_target(execution)
    assert evaluations["eth0"].status is E.INSUFFICIENT_DATA
    assert evaluations["wlan0"].status is E.MATCHED
    assert len(execution.findings) == 1
    assert execution.findings[0].target == "wlan0"


@pytest.mark.parametrize("rule", RULES)
def test_partial_result_with_rejected_interface_keeps_others(make_context, make_result, rule):
    good = all_counters(0)
    result = section(
        make_result, [interface(1, "eth0", good, good)], S.PARTIAL, (("parsing_failed", "interfaces"),), rejected=1,
    )
    execution = run_rule(rule, make_context(interface_statistics=result))

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].status is E.NOT_MATCHED


def test_several_interfaces_are_targeted_separately(make_context, make_result):
    interfaces = [
        interface(1, "lo", all_counters(0), all_counters(0)),
        interface(2, "eth0", all_counters(5), all_counters(0)),
        interface(3, "br-lan.4", all_counters(9), all_counters(0)),
        interface(4, "wlan0"),
    ]
    context = make_context(interface_statistics=section(make_result, interfaces))
    execution = run_rule(RULES[0], context)

    evaluations = by_target(execution)
    assert evaluations["lo"].status is E.NOT_MATCHED
    assert evaluations["eth0"].status is E.MATCHED
    assert evaluations["br-lan.4"].status is E.MATCHED
    assert evaluations["wlan0"].status is E.INSUFFICIENT_DATA
    assert len(execution.findings) == 2
    ids = []
    for finding in execution.findings:
        ids.append(finding.finding_id)
        for item in finding.evidence:
            assert item.target == finding.target
    assert ids == ["LINK_001.2", "LINK_001.3"]


def test_all_rules_together_have_unique_finding_ids(make_context, make_result):
    side = all_counters(3)
    context = make_context(interface_statistics=section(make_result, [interface(1, "eth0", side, side)]))
    definitions = []
    for rule in RULES:
        definitions.append(RuleDefinition(rule[0], rule[1]))
    execution = execute_rules(context, tuple(definitions))

    ids = []
    for finding in execution.findings:
        ids.append(finding.finding_id)
    assert ids == ["LINK_001.1", "LINK_002.1", "LINK_003.1", "LINK_004.1"]


def test_duplicate_interface_names_are_insufficient(make_context, make_result):
    side = all_counters(3)
    interfaces = [interface(1, "eth0", side, side), interface(2, "eth0", side, side)]
    execution = run_rule(RULES[0], make_context(interface_statistics=section(make_result, interfaces)))

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].target == SECTION
    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.findings == ()


@pytest.mark.parametrize("rule", RULES)
def test_absent_section_is_not_applicable(make_context, rule):
    execution = run_rule(rule, make_context())

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].target == SECTION
    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.findings == ()


@pytest.mark.parametrize("rule", RULES)
def test_not_requested_is_not_applicable(make_context, make_result, rule):
    result = make_result(SECTION, S.NOT_COLLECTED, None, (("not_requested", None),))
    execution = run_rule(rule, make_context(interface_statistics=result))

    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].target == SECTION


@pytest.mark.parametrize("rule", RULES)
def test_unsupported_is_not_applicable(make_context, make_result, rule):
    result = make_result(SECTION, S.UNSUPPORTED, None, (("unsupported_platform", None),))
    execution = run_rule(rule, make_context(interface_statistics=result))

    assert execution.evaluations[0].status is E.NOT_APPLICABLE


@pytest.mark.parametrize("rule", RULES)
def test_no_interfaces_is_not_applicable(make_context, make_result, rule):
    execution = run_rule(rule, make_context(interface_statistics=section(make_result, [])))

    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].target == SECTION
    assert execution.findings == ()


FAILURES = (
    (S.FAILED, "command_failed"),
    (S.UNAVAILABLE, "command_not_found"),
    (S.FAILED, "command_permission_denied"),
    (S.TIMEOUT, "command_timeout"),
    (S.NOT_COLLECTED, "time_budget_exhausted"),
)


@pytest.mark.parametrize("rule", RULES)
@pytest.mark.parametrize("failure", FAILURES)
def test_failed_collection_is_insufficient_without_finding(make_context, make_result, rule, failure):
    result = make_result(SECTION, failure[0], None, ((failure[1], None),))
    execution = run_rule(rule, make_context(interface_statistics=result))

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].target == SECTION
    assert execution.findings == ()


def test_invalid_counter_values_are_rejected_by_the_snapshot(make_result):
    for bad in (-1, MAX_COUNTER + 1, True, 1.5, "3"):
        side = counters(bytes=1, packets=1, errors=bad, dropped=0)
        with pytest.raises(ValueError) as caught:
            section(make_result, [interface(1, "eth0", side, side)])
        assert "traffic counters" in str(caught.value)


def test_counters_without_source_are_rejected_by_the_snapshot(make_result):
    item = interface(1, "eth0", all_counters(1), all_counters(1))
    item.statistics_source = None
    with pytest.raises(ValueError) as caught:
        section(make_result, [item])
    assert "statistics source" in str(caught.value)


def test_completed_result_with_invalid_fields_is_rejected_by_the_snapshot(make_result):
    item = interface(1, "eth0", all_counters(1), all_counters(1), invalid=1)
    with pytest.raises(ValueError) as caught:
        section(make_result, [item])
    assert "completed interface statistics" in str(caught.value)


def test_evidence_comes_from_the_snapshot_and_none_is_not_zero(make_context, make_result):
    partial = counters(bytes=1, packets=1)
    result = section(make_result, [interface(1, "eth0", partial, partial)])
    values = {}
    for item in interface_statistics_evidence(result):
        values[item.field] = item.value
    assert values["rx.errors"] is None


@pytest.mark.parametrize("rule", RULES)
def test_rules_are_deterministic_and_do_not_modify_the_snapshot(make_context, make_result, rule):
    side = all_counters(4)
    context = make_context(interface_statistics=section(make_result, [interface(1, "eth0", side, side)]))

    first = run_rule(rule, context)
    second = run_rule(rule, context)

    assert first == second
    assert rule[1](context) == rule[1](context)


def test_invalid_interface_name_is_rejected_by_the_snapshot(make_result):
    with pytest.raises(ValueError) as caught:
        section(make_result, [interface(1, "veth1@if4", all_counters(1), all_counters(1))])
    assert "interface name" in str(caught.value)
