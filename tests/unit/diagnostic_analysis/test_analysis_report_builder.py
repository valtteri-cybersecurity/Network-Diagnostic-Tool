"""Unit tests for the analysis report builder and analyze_snapshot (phase 15.5).

The rule result checks themselves are tested in test_analysis_engine.py and
test_analysis_models.py; these tests check that the report builder goes through
them and assembles the engine's output without changing it.
"""

import copy
import dataclasses

import pytest

from network_diagnostic.diagnostic_analysis import report_builder
from network_diagnostic.diagnostic_analysis.engine import RuleDefinition, execute_rules
from network_diagnostic.diagnostic_analysis.evidence import snapshot_evidence
from network_diagnostic.diagnostic_analysis.models import (
    AnalysisReport, DiagnosticFinding, EvaluationStatus, RuleEvaluation, RuleResult, Severity,
)
from network_diagnostic.diagnostic_analysis.report_builder import (
    GENERAL_LIMITATIONS, NO_RULES_LIMITATION, analyze_snapshot, build_analysis_report,
)
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_LIMITATIONS, RULESET_VERSION
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.interfaces.models import NetworkInterface
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
TOTAL = PacketLossStatus.TOTAL_LOSS
SCOPE_LIMITATIONS = GENERAL_LIMITATIONS + RULESET_LIMITATIONS


def no_reply(make_ping):
    return make_ping("gateway", received=0, loss=100.0, reachable=False, loss_status=TOTAL)


def snapshot_limitations(report):
    """The limitations after the general and ruleset scope."""
    assert report.limitations[:len(SCOPE_LIMITATIONS)] == SCOPE_LIMITATIONS
    return report.limitations[len(SCOPE_LIMITATIONS):]


def statuses(report):
    found = {}
    for evaluation in report.evaluations:
        found[(evaluation.rule_id, evaluation.target)] = evaluation.status
    return found


def test_ruleset_version_is_a_single_constant_separate_from_other_versions():
    assert RULESET_VERSION == "0.8.0"
    assert report_builder.RULESET_VERSION is RULESET_VERSION
    assert report_builder.ANALYSIS_RULES is ANALYSIS_RULES


def test_report_uses_captured_observations_through_correlation(make_context, make_ping, monkeypatch):
    snapshot = make_context(pings=(make_ping("gateway"),)).snapshot
    expected = copy.deepcopy(snapshot)
    correlate = report_builder.correlate_findings
    observations = []

    def external_edit(working):
        snapshot.pings[0].value.packet_loss_percent = -1
        observations.append(working.snapshot)
        return RuleResult(evaluations=(RuleEvaluation("test.external_edit", E.NOT_MATCHED),))

    def verify_correlation(context, execution):
        # Even the last rule's retained workspace is independent of correlation.
        observations[0].pings[0].value.packet_loss_percent = -1
        assert context.snapshot == expected
        return correlate(context, execution)

    monkeypatch.setattr(report_builder, "ANALYSIS_RULES", (RuleDefinition("test.external_edit", external_edit),))
    monkeypatch.setattr(report_builder, "correlate_findings", verify_correlation)

    report = analyze_snapshot(snapshot)

    assert report.snapshot_id == expected.snapshot_id
    assert report.evaluations[0].rule_id == "test.external_edit"


# --- Reports from the production ruleset ---------------------------------------------


def test_report_without_findings(make_context, make_ping, make_result):
    routing = make_result("routing", S.NOT_COLLECTED, issues=(("not_requested", None),))
    snapshot = make_context(routing=routing, pings=(make_ping("gateway"),)).snapshot

    report = analyze_snapshot(snapshot)

    assert type(report) is AnalysisReport
    assert report.snapshot_id == snapshot.snapshot_id
    assert report.ruleset_version == RULESET_VERSION
    assert report.findings == ()
    assert report.conclusions == ()
    assert statuses(report)[("NET_004", "ping.gateway")] is E.NOT_MATCHED
    assert statuses(report)[("SYS_001", "routing")] is E.NOT_APPLICABLE
    assert snapshot_limitations(report) == ("Diagnostic operations not requested: 1. They were not measured or analysed.",)


def test_valid_snapshot_with_overlong_device_and_socket_text_is_analysed(make_context, make_result):
    # Phase 16.9 regression: the snapshot accepts these texts without a length
    # bound; analyze_snapshot must not raise ValueError for a valid snapshot.
    overlong = "x" * 3000
    interfaces = make_result("interfaces", S.COMPLETED, [
        NetworkInterface(device="eth0", interface_type=overlong, state=overlong),
    ])
    sockets = make_result("listening_sockets", S.COMPLETED, [
        ListeningSocket(protocol="tcp", state=overlong, local_address="0.0.0.0", local_port="22"),
    ])
    snapshot = make_context(interfaces=interfaces, listening_sockets=sockets).snapshot

    report = analyze_snapshot(snapshot)

    # The state is missing evidence, so the socket is not known to listen (as for state None).
    assert statuses(report)[("SEC_001", "tcp:0.0.0.0:22")] is E.NOT_APPLICABLE
    for finding in report.findings:
        for item in finding.evidence:
            assert item.value != overlong


def test_report_with_one_finding(make_context):
    report = analyze_snapshot(make_context().snapshot)

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.finding_id == "ROUTE_001.ipv4"
    assert finding.severity is Severity.INFO
    assert statuses(report)[("ROUTE_001", "ipv4")] is E.MATCHED
    assert report.conclusions == ()


def test_report_with_several_findings_keeps_rule_order(make_context, make_ping, make_result):
    context = make_context(
        pings=(no_reply(make_ping),),
        dns_query=make_result("dns.query", S.FAILED, issues=(("command_execution_failed", None),)),
        listening_sockets=make_result("listening_sockets", S.UNAVAILABLE, issues=(("command_not_found", None),)),
    )

    report = analyze_snapshot(context.snapshot)

    finding_ids = []
    for finding in report.findings:
        finding_ids.append(finding.finding_id)
    assert finding_ids == [
        "SYS_001.5.command_execution_failed", "SYS_004.3.command_not_found", "NET_004.gateway", "ROUTE_001.ipv4",
    ]


def test_report_is_the_engine_output_unchanged(make_context, make_ping, make_result):
    context = make_context(
        pings=(no_reply(make_ping), make_ping("internet")),
        dns_latency=make_result("dns.latency", S.TIMEOUT, issues=(("command_timeout", None),)),
    )
    execution = execute_rules(context, ANALYSIS_RULES)

    report = analyze_snapshot(context.snapshot)

    # Same objects in the same order: evaluations, findings, severities and evidence unchanged.
    assert report.evaluations == execution.evaluations
    assert report.findings == execution.findings
    assert len(report.evaluations) == len(execution.evaluations)
    for index, finding in enumerate(report.findings):
        assert finding.evidence == execution.findings[index].evidence
        assert finding.severity is execution.findings[index].severity


def test_every_evaluation_status_is_kept(make_context, make_ping, make_result):
    context = make_context(
        pings=(make_result("ping.gateway", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),)),),
        dns_query=make_result("dns.query", S.FAILED, issues=(("parsing_failed", None),)),
    )

    report = analyze_snapshot(context.snapshot)

    found = statuses(report)
    assert found[("SYS_001", "routing")] is E.NOT_MATCHED
    assert found[("SYS_001", "dns.query")] is E.MATCHED
    assert found[("SYS_001", "ping.gateway")] is E.INSUFFICIENT_DATA
    assert found[("SYS_001", "system_info")] is E.NOT_APPLICABLE
    assert found[("NET_004", "ping.gateway")] is E.INSUFFICIENT_DATA
    for evaluation in report.evaluations:
        if evaluation.status in (E.INSUFFICIENT_DATA, E.NOT_APPLICABLE):
            assert evaluation.reason


def test_every_finding_belongs_to_a_matched_evaluation_in_the_report(make_context, make_ping, make_result):
    context = make_context(
        pings=(no_reply(make_ping),),
        interfaces=make_result("interfaces", S.FAILED, issues=(("parsing_failed", None),)),
    )

    report = analyze_snapshot(context.snapshot)

    assert len(report.findings) == 3
    found = statuses(report)
    known_evidence = snapshot_evidence(context)
    for finding in report.findings:
        assert found[(finding.rule_id, finding.target)] is E.MATCHED
        for item in finding.evidence:
            assert item in known_evidence


# --- Limitations ---------------------------------------------------------------------


def test_limitations_count_what_this_snapshot_is_missing(make_context, make_ping, make_result):
    context = make_context(
        pings=(no_reply(make_ping), make_result("ping.internet", S.NOT_COLLECTED, issues=(("not_requested", None),))),
        routing=make_result("routing", S.UNAVAILABLE, issues=(("command_not_found", None),)),
        dns_query=make_result("dns.query", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),)),
        dns_latency=make_result("dns.latency", S.NOT_COLLECTED, issues=(("not_requested", None),)),
    )

    report = analyze_snapshot(context.snapshot)

    assert snapshot_limitations(report) == (
        "Diagnostic operations without usable data: 2. Their observations could not be analysed, "
        "and missing data is not evidence of a network fault.",
        "Diagnostic operations not requested: 2. They were not measured or analysed.",
        # Five DNS-query evaluations and five routing evaluations lack data.
        "Rule evaluations without the data they need: 10. Each states its reason and is not a negative result.",
    )


def test_partial_results_are_a_limitation_and_still_analysed(make_context, make_ping, make_result):
    issues = (
        ("command_execution_failed", "routes"), ("dependency_unavailable", "interface"),
        ("dependency_unavailable", "ip_address"), ("dependency_unavailable", "gateway"),
    )
    partial = make_result("routing", S.PARTIAL, RoutingSnapshot(hostname="host"), issues)

    report = analyze_snapshot(make_context(routing=partial, pings=(make_ping("gateway"),)).snapshot)

    assert snapshot_limitations(report) == (
        "Diagnostic operations collected only partially: 1. Only their usable parts were analysed.",
        "Rule evaluations without the data they need: 5. Each states its reason and is not a negative result.",
    )
    assert statuses(report)[("SYS_001", "routing")] is E.MATCHED
    assert statuses(report)[("NET_004", "ping.gateway")] is E.NOT_MATCHED


def test_limitation_texts_are_unique_printable_ascii(make_context, make_result):
    context = make_context(
        routing=make_result("routing", S.FAILED, issues=(("command_execution_failed", None),)),
        pings=(make_result("ping.gateway", S.UNAVAILABLE, issues=(("dependency_unavailable", None),)),),
    )

    report = analyze_snapshot(context.snapshot)

    texts = list(report.limitations)
    for finding in report.findings:
        texts.append(finding.title)
        texts.append(finding.description)
    for evaluation in report.evaluations:
        if evaluation.reason is not None:
            texts.append(evaluation.reason)
    for text in texts:
        for character in text:
            # Printable ASCII excludes C0 and C1 controls and Unicode direction controls.
            assert 32 <= ord(character) <= 126, text
    assert len(set(report.limitations)) == len(report.limitations)


# --- Snapshot identity, immutability and determinism ---------------------------------


def test_report_is_immutable_and_independent_of_later_snapshot_changes(make_context, make_ping):
    snapshot = make_context(pings=(no_reply(make_ping),)).snapshot
    original = copy.deepcopy(snapshot)

    report = analyze_snapshot(snapshot)

    assert snapshot == original
    before = copy.deepcopy(report)
    snapshot.pings[0].value.packets_sent = 9
    snapshot.pings[0].value.packet_loss_percent = 0.0
    assert report == before
    assert report.findings[0].evidence[1].value == 4
    assert type(report.findings) is tuple
    assert type(report.evaluations) is tuple
    assert type(report.limitations) is tuple
    with pytest.raises(dataclasses.FrozenInstanceError):
        report.snapshot_id = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b35"
    with pytest.raises(dataclasses.FrozenInstanceError):
        report.findings[0].evidence[1].value = 9


def test_same_snapshot_gives_the_same_report(make_context, make_ping, make_result):
    def build_snapshot():
        return make_context(
            pings=(no_reply(make_ping),),
            dns_query=make_result("dns.query", S.FAILED, issues=(("parsing_failed", None),)),
        ).snapshot

    snapshot = build_snapshot()
    first = analyze_snapshot(snapshot)
    second = analyze_snapshot(snapshot)
    third = analyze_snapshot(build_snapshot())

    assert first == second == third
    assert first.limitations == third.limitations
    assert first.snapshot_id == snapshot.snapshot_id


# --- Errors --------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "snapshot", {}])
def test_anything_but_a_snapshot_is_rejected(value):
    with pytest.raises(ValueError) as caught:
        analyze_snapshot(value)

    assert str(caught.value) == "snapshot must be a DiagnosticSnapshot"


def test_invalid_snapshot_is_rejected_by_its_own_validation(make_context):
    snapshot = make_context().snapshot
    snapshot.snapshot_id = "not-a-uuid"

    with pytest.raises(ValueError):
        analyze_snapshot(snapshot)


def first_evidence(context):
    return snapshot_evidence(context)[0]


def simple_finding(context, finding_id, rule_id="TST_001"):
    return DiagnosticFinding(
        finding_id=finding_id, rule_id=rule_id, category="test", severity=Severity.INFO, title="Test",
        description="Test finding.", evidence=(first_evidence(context),),
    )


def matched_rule(rule_id, finding_id):
    def evaluate(context):
        return RuleResult(
            evaluations=(RuleEvaluation(rule_id, E.MATCHED),), findings=(simple_finding(context, finding_id, rule_id),),
        )
    return RuleDefinition(rule_id, evaluate)


def build(context, rules, version="0.1.0", limitations=()):
    return build_analysis_report(context, rules, version, limitations)


def test_custom_rules_keep_their_order_and_their_version(make_context):
    context = make_context()
    rules = (matched_rule("TST_002", "TST_002.a"), matched_rule("TST_001", "TST_001.a"))

    report = build(context, rules, "1.2.3-test", ("Test ruleset scope.",))

    assert report.ruleset_version == "1.2.3-test"
    assert report.evaluations[0].rule_id == "TST_002"
    assert report.findings[1].finding_id == "TST_001.a"
    assert report.limitations == GENERAL_LIMITATIONS + ("Test ruleset scope.",)


def test_duplicate_finding_ids_are_rejected(make_context):
    rules = (matched_rule("TST_001", "SAME.id"), matched_rule("TST_002", "SAME.id"))

    with pytest.raises(ValueError) as caught:
        build(make_context(), rules)

    assert str(caught.value) == "rule TST_002 repeated finding_id SAME.id"


def test_invalid_rule_result_is_rejected(make_context):
    def evaluate(context):
        return (RuleEvaluation("TST_001", E.NOT_MATCHED),)

    with pytest.raises(ValueError) as caught:
        build(make_context(), (RuleDefinition("TST_001", evaluate),))

    assert str(caught.value) == "rule TST_001 must return a RuleResult"


def test_finding_of_another_rule_is_rejected(make_context):
    def evaluate(context):
        return RuleResult(
            evaluations=(RuleEvaluation("TST_002", E.MATCHED),), findings=(simple_finding(context, "TST_002.a", "TST_002"),),
        )

    with pytest.raises(ValueError) as caught:
        build(make_context(), (RuleDefinition("TST_001", evaluate),))

    assert str(caught.value) == "rule TST_001 returned an evaluation of rule TST_002"


def test_programming_error_in_a_rule_is_not_turned_into_a_report(make_context):
    def evaluate(context):
        raise RuntimeError("broken rule")

    with pytest.raises(RuntimeError) as caught:
        build(make_context(), (RuleDefinition("TST_001", evaluate),))

    assert str(caught.value) == "broken rule"


def test_empty_rule_tuple_is_reported_as_no_analysis(make_context):
    report = build(make_context(), ())

    assert report.evaluations == ()
    assert report.findings == ()
    assert report.limitations == GENERAL_LIMITATIONS + (NO_RULES_LIMITATION,)


@pytest.mark.parametrize(("version", "limitations"), [
    ("", ()),
    ("0.1.0 beta", ()),
    ("0.1.0", ["Not a tuple."]),
    ("0.1.0", ("",)),
    ("0.1.0", ("Bad\x85text.",)),
    ("0.1.0", (GENERAL_LIMITATIONS[0],)),
])
def test_invalid_version_or_ruleset_limitations_are_rejected(make_context, version, limitations):
    with pytest.raises(ValueError):
        build(make_context(), (), version, limitations)
