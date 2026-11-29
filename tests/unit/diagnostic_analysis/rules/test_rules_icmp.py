"""Unit tests for NET_004 – Gateway ICMP No Response (phase 15.4)."""

import copy

import pytest

from network_diagnostic.diagnostic_analysis.engine import RuleDefinition, execute_rules
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Evidence, Severity
from network_diagnostic.diagnostic_analysis.rules.icmp import (
    evaluate_external_icmp_no_response, evaluate_gateway_icmp_no_response, evaluate_icmp_errors_observed,
    evaluate_loopback_icmp_no_response, evaluate_partial_packet_loss,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
NET_004 = (RuleDefinition("NET_004", evaluate_gateway_icmp_no_response),)
TOTAL = PacketLossStatus.TOTAL_LOSS
PARTIAL = PacketLossStatus.PARTIAL_LOSS


def run(context):
    execution = execute_rules(context, NET_004)
    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].target == "ping.gateway"
    return execution


def no_reply(make_ping, **changes):
    values = {"sent": 4, "received": 0, "loss": 100.0, "reachable": False, "loss_status": TOTAL}
    values.update(changes)
    return make_ping("gateway", **values)


# --- Usable measurements -------------------------------------------------------------


def test_all_replies_are_not_matched(make_context, make_ping):
    execution = run(make_context(pings=(make_ping("gateway"),)))

    assert execution.evaluations[0].status is E.NOT_MATCHED
    assert execution.findings == ()


def test_partial_loss_is_not_total_no_response(make_context, make_ping):
    ping = make_ping("gateway", received=1, loss=75.0, loss_status=PARTIAL)

    execution = run(make_context(pings=(ping,)))

    assert execution.evaluations[0].status is E.NOT_MATCHED
    assert execution.findings == ()


def test_no_reply_with_total_loss_is_matched_with_its_evidence(make_context, make_ping):
    execution = run(make_context(pings=(no_reply(make_ping),)))

    assert execution.evaluations[0].status is E.MATCHED
    finding = execution.findings[0]
    assert finding.finding_id == "NET_004.gateway"
    assert finding.rule_id == "NET_004"
    assert finding.target == "ping.gateway"
    assert finding.category == "icmp"
    assert finding.severity is Severity.WARNING
    assert finding.title == "Gateway ICMP response not received"
    assert finding.description == (
        "The gateway did not return any ICMP Echo Replies during the completed measurement. "
        "This observation alone does not establish a gateway failure or a general network outage."
    )
    assert finding.evidence == (
        Evidence("ping.gateway", "collection_status", "completed", "gateway"),
        Evidence("ping.gateway", "packets_sent", 4, "gateway", "packets"),
        Evidence("ping.gateway", "packets_received", 0, "gateway", "packets"),
        Evidence("ping.gateway", "packet_loss_percent", 100.0, "gateway", "%"),
    )


def test_integer_total_loss_is_matched(make_context, make_ping):
    execution = run(make_context(pings=(no_reply(make_ping, loss=100),)))

    assert execution.findings[0].evidence[3] == Evidence("ping.gateway", "packet_loss_percent", 100, "gateway", "%")


def test_icmp_error_messages_are_no_echo_replies_and_are_kept_as_evidence(make_context, make_ping):
    execution = run(make_context(pings=(no_reply(make_ping, icmp_errors=3),)))

    assert execution.evaluations[0].status is E.MATCHED
    assert execution.findings[0].evidence[-1] == Evidence("ping.gateway", "icmp_errors", 3, "gateway")


def test_missing_reachability_is_not_treated_as_false(make_context, make_ping):
    matched = run(make_context(pings=(no_reply(make_ping, reachable=None),)))
    replied = run(make_context(pings=(make_ping("gateway", reachable=None),)))

    assert matched.evaluations[0].status is E.MATCHED
    assert replied.evaluations[0].status is E.NOT_MATCHED


# --- Insufficient data ---------------------------------------------------------------


@pytest.mark.parametrize(("changes", "reason"), [
    ({"sent": None}, "The gateway ping did not report packet counts and loss."),
    ({"received": None}, "The gateway ping did not report packet counts and loss."),
    ({"loss": None}, "The gateway ping did not report packet counts and loss."),
    ({"sent": 0}, "The gateway ping sent no packets."),
    ({"loss": 0.0}, "The gateway ping reported no replies without 100 % loss."),
    ({"received": 2, "reachable": True}, "The gateway ping reported replies together with 100 % loss."),
    ({"reachable": True}, "The gateway ping reachability contradicts its reply count."),
])
def test_missing_or_contradictory_values_give_no_finding(make_context, make_ping, changes, reason):
    execution = run(make_context(pings=(no_reply(make_ping, **changes),)))

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].reason == reason
    assert execution.findings == ()


def test_replies_with_false_reachability_are_contradictory(make_context, make_ping):
    execution = run(make_context(pings=(make_ping("gateway", reachable=False),)))

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA


@pytest.mark.parametrize(("status", "code", "reason"), [
    (S.UNAVAILABLE, "command_not_found", "The ping command was not available, so no gateway measurement exists."),
    (S.UNAVAILABLE, "command_untrusted", "The ping command was not available, so no gateway measurement exists."),
    (S.FAILED, "command_permission_denied", "Permission to run ping was denied, so no gateway measurement exists."),
    (S.FAILED, "command_execution_failed", "The gateway ping did not produce a usable measurement."),
    (S.FAILED, "parsing_failed", "The gateway ping did not produce a usable measurement."),
    (S.FAILED, "measurement_failed", "The gateway ping did not produce a usable measurement."),
    (S.TIMEOUT, "command_timeout", "The gateway ping was stopped by a timeout before it completed."),
    (S.TIMEOUT, "time_budget_interrupted", "The gateway ping was stopped by a timeout before it completed."),
    (S.NOT_COLLECTED, "time_budget_exhausted", "The gateway ping was not started because the time budget ran out."),
    (S.UNAVAILABLE, "dependency_unavailable", "The gateway ping target could not be determined."),
])
def test_unusable_gateway_ping_is_insufficient_data(make_context, make_result, status, code, reason):
    result = make_result("ping.gateway", status, issues=((code, None),))

    execution = run(make_context(pings=(result,)))

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].reason == reason
    assert execution.findings == ()


# --- Not applicable ------------------------------------------------------------------


def test_gateway_ping_that_was_not_requested_is_not_applicable(make_context, make_ping):
    execution = run(make_context(pings=(make_ping("internet", received=0, loss=100.0, reachable=False,
                                                  loss_status=TOTAL),)))

    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].reason == "The gateway ping was not requested."
    assert execution.findings == ()


def test_no_pings_at_all_is_not_applicable(make_context):
    assert run(make_context()).evaluations[0].status is E.NOT_APPLICABLE


def test_unsupported_platform_is_not_applicable(make_context, make_result):
    result = make_result("ping.gateway", S.UNSUPPORTED, issues=(("unsupported_platform", None),))

    execution = run(make_context(pings=(result,)))

    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].reason == "The gateway ping is not supported on this platform."


def test_missing_routing_gateway_field_alone_does_not_make_the_rule_inapplicable(make_context, make_result, make_ping):
    routing = make_result("routing", S.COMPLETED, RoutingSnapshot(hostname="host", routes=[]))

    execution = run(make_context(routing=routing, pings=(no_reply(make_ping),)))

    assert execution.evaluations[0].status is E.MATCHED


# --- Targets and determinism ---------------------------------------------------------


def test_only_the_gateway_measurement_is_used(make_context, make_ping):
    pings = (
        make_ping("localhost"),
        no_reply(make_ping),
        make_ping("internet"),
        make_ping("google.com", received=0, loss=100.0, reachable=False, loss_status=TOTAL),
    )

    execution = run(make_context(pings=pings))

    assert execution.evaluations[0].status is E.MATCHED
    for item in execution.findings[0].evidence:
        assert item.operation_id == "ping.gateway"
        assert item.target == "gateway"


def test_other_targets_do_not_replace_a_failed_gateway_ping(make_context, make_ping, make_result):
    pings = (
        make_result("ping.gateway", S.UNAVAILABLE, issues=(("command_not_found", None),)),
        make_ping("internet", received=0, loss=100.0, reachable=False, loss_status=TOTAL),
    )

    execution = run(make_context(pings=pings))

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA


def test_finding_is_deterministic_and_the_snapshot_is_unchanged(make_context, make_ping):
    context = make_context(pings=(no_reply(make_ping),))
    original = copy.deepcopy(context.snapshot)

    first = run(context)
    second = run(context)
    third = run(make_context(pings=(no_reply(make_ping),)))

    assert first == second == third
    assert context.snapshot == original


# --- NET_001, NET_005, NET_006 and NET_009 (phase 16.4) -----------------------------

NET_001 = (RuleDefinition("NET_001", evaluate_loopback_icmp_no_response),)
NET_005 = (RuleDefinition("NET_005", evaluate_external_icmp_no_response),)
NET_006 = (RuleDefinition("NET_006", evaluate_partial_packet_loss),)
NET_009 = (RuleDefinition("NET_009", evaluate_icmp_errors_observed),)
ALL_TARGETS = ("localhost", "gateway", "internet", "google.com")


def silent(make_ping, name, **changes):
    values = {"sent": 3, "received": 0, "loss": 100.0, "reachable": False, "loss_status": TOTAL}
    values.update(changes)
    return make_ping(name, **values)


def lossy(make_ping, name, **changes):
    values = {"sent": 4, "received": 3, "loss": 25.0, "reachable": True, "loss_status": PARTIAL}
    values.update(changes)
    return make_ping(name, **values)


def statuses(execution):
    result = {}
    for evaluation in execution.evaluations:
        result[evaluation.target] = evaluation.status
    return result


UNUSABLE = [
    (S.UNAVAILABLE, "command_not_found", E.INSUFFICIENT_DATA),
    (S.FAILED, "command_permission_denied", E.INSUFFICIENT_DATA),
    (S.FAILED, "parsing_failed", E.INSUFFICIENT_DATA),
    (S.FAILED, "measurement_failed", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "command_timeout", E.INSUFFICIENT_DATA),
    (S.TIMEOUT, "time_budget_interrupted", E.INSUFFICIENT_DATA),
    (S.NOT_COLLECTED, "time_budget_exhausted", E.INSUFFICIENT_DATA),
    (S.NOT_COLLECTED, "not_requested", E.NOT_APPLICABLE),
    (S.UNSUPPORTED, "unsupported_platform", E.NOT_APPLICABLE),
]


def test_net_004_is_unchanged_next_to_the_new_rules(make_context, make_ping):
    execution = run(make_context(pings=(no_reply(make_ping),)))

    assert execution.findings[0].finding_id == "NET_004.gateway"
    assert execution.findings[0].title == "Gateway ICMP response not received"


# NET_001


def test_net_001_total_no_response_is_matched(make_context, make_ping):
    execution = execute_rules(make_context(pings=(silent(make_ping, "localhost"),)), NET_001)

    assert statuses(execution) == {"ping.localhost": E.MATCHED}
    finding = execution.findings[0]
    assert finding.finding_id == "NET_001.localhost"
    assert finding.rule_id == "NET_001"
    assert finding.target == "ping.localhost"
    assert finding.severity is Severity.WARNING
    assert finding.title == "Loopback ICMP response not received"
    assert finding.evidence == (
        Evidence("ping.localhost", "collection_status", "completed", "localhost"),
        Evidence("ping.localhost", "packets_sent", 3, "localhost", "packets"),
        Evidence("ping.localhost", "packets_received", 0, "localhost", "packets"),
        Evidence("ping.localhost", "packet_loss_percent", 100.0, "localhost", "%"),
    )


def test_net_001_replies_and_partial_loss_are_not_matched(make_context, make_ping):
    for ping in (make_ping("localhost"), lossy(make_ping, "localhost")):
        execution = execute_rules(make_context(pings=(ping,)), NET_001)

        assert statuses(execution) == {"ping.localhost": E.NOT_MATCHED}
        assert execution.findings == ()


def test_net_001_keeps_icmp_errors_as_evidence(make_context, make_ping):
    execution = execute_rules(make_context(pings=(silent(make_ping, "localhost", icmp_errors=2),)), NET_001)

    assert execution.findings[0].evidence[-1] == Evidence("ping.localhost", "icmp_errors", 2, "localhost")


def test_net_001_ignores_other_targets(make_context, make_ping):
    pings = (silent(make_ping, "gateway"), silent(make_ping, "internet"), make_ping("localhost"))

    execution = execute_rules(make_context(pings=pings), NET_001)

    assert statuses(execution) == {"ping.localhost": E.NOT_MATCHED}


def test_net_001_not_requested_is_not_applicable(make_context, make_ping):
    execution = execute_rules(make_context(pings=(make_ping("gateway"),)), NET_001)

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].target is None
    assert execution.findings == ()


@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE)
def test_net_001_unusable_ping(make_context, make_result, status, code, expected):
    result = make_result("ping.localhost", status, issues=((code, None),))

    execution = execute_rules(make_context(pings=(result,)), NET_001)

    assert statuses(execution) == {"ping.localhost": expected}
    assert execution.evaluations[0].reason is not None
    assert execution.findings == ()


# NET_005


def test_net_005_each_external_target_is_evaluated_separately(make_context, make_ping):
    pings = (silent(make_ping, "internet"), make_ping("google.com"), silent(make_ping, "gateway"))

    execution = execute_rules(make_context(pings=pings), NET_005)

    assert statuses(execution) == {"ping.internet": E.MATCHED, "ping.google.com": E.NOT_MATCHED}
    assert len(execution.findings) == 1
    finding = execution.findings[0]
    assert finding.finding_id == "NET_005.internet"
    assert finding.target == "ping.internet"
    assert finding.title == "External ICMP response not received"
    assert "does not show that the internet is down" in finding.description


def test_net_005_hostname_target_id_is_valid(make_context, make_ping):
    execution = execute_rules(make_context(pings=(silent(make_ping, "google.com"),)), NET_005)

    assert execution.findings[0].finding_id == "NET_005.google.com"
    assert execution.findings[0].evidence[0] == Evidence("ping.google.com", "collection_status", "completed", "google.com")


def test_net_005_never_uses_gateway_or_localhost(make_context, make_ping):
    pings = (silent(make_ping, "gateway"), silent(make_ping, "localhost"))

    execution = execute_rules(make_context(pings=pings), NET_005)

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.findings == ()


def test_net_005_partial_loss_is_not_matched(make_context, make_ping):
    execution = execute_rules(make_context(pings=(lossy(make_ping, "internet"),)), NET_005)

    assert statuses(execution) == {"ping.internet": E.NOT_MATCHED}


def test_net_005_technical_failure_is_not_a_negative_measurement(make_context, make_result, make_ping):
    pings = (
        make_result("ping.internet", S.FAILED, issues=(("measurement_failed", None),)),
        make_result("ping.google.com", S.TIMEOUT, issues=(("command_timeout", None),)),
    )

    execution = execute_rules(make_context(pings=pings), NET_005)

    assert statuses(execution) == {
        "ping.internet": E.INSUFFICIENT_DATA, "ping.google.com": E.INSUFFICIENT_DATA,
    }
    assert execution.findings == ()


def test_net_005_time_budget_and_not_requested(make_context, make_result):
    pings = (
        make_result("ping.internet", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),)),
        make_result("ping.google.com", S.NOT_COLLECTED, issues=(("not_requested", None),)),
    )

    execution = execute_rules(make_context(pings=pings), NET_005)

    assert statuses(execution) == {"ping.internet": E.INSUFFICIENT_DATA, "ping.google.com": E.NOT_APPLICABLE}


# Shared contradiction handling


@pytest.mark.parametrize("rule", [NET_001, NET_005, NET_006])
@pytest.mark.parametrize("changes", [
    {"sent": None}, {"received": None}, {"loss": None}, {"sent": 0, "received": 0}, {"loss": 0.0},
])
def test_missing_or_contradictory_counts_give_no_finding(make_context, make_ping, rule, changes):
    name = "localhost"
    if rule is NET_005:
        name = "internet"
    elif rule is NET_006:
        name = "gateway"
    ping = silent(make_ping, name, **changes)
    if rule is NET_006:
        ping = lossy(make_ping, name, **changes)

    execution = execute_rules(make_context(pings=(ping,)), rule)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
    assert execution.evaluations[0].reason
    assert execution.findings == ()


# NET_006


@pytest.mark.parametrize("name", ALL_TARGETS)
def test_net_006_partial_loss_is_matched_for_every_target(make_context, make_ping, name):
    execution = execute_rules(make_context(pings=(lossy(make_ping, name),)), NET_006)

    assert statuses(execution) == {"ping." + name: E.MATCHED}
    finding = execution.findings[0]
    assert finding.finding_id == "NET_006." + name
    assert finding.severity is Severity.INFO
    assert finding.title == "Partial ICMP packet loss observed"
    assert finding.evidence == (
        Evidence("ping." + name, "collection_status", "completed", name),
        Evidence("ping." + name, "packets_sent", 4, name, "packets"),
        Evidence("ping." + name, "packets_received", 3, name, "packets"),
        Evidence("ping." + name, "packet_loss_percent", 25.0, name, "%"),
    )


def test_net_006_boundaries(make_context, make_ping):
    one_reply = lossy(make_ping, "localhost", sent=3, received=1, loss=66.7)
    one_lost = lossy(make_ping, "gateway", sent=3, received=2, loss=33.3)
    none_lost = make_ping("internet")
    none_replied = silent(make_ping, "google.com")

    execution = execute_rules(make_context(pings=(one_reply, one_lost, none_lost, none_replied)), NET_006)

    assert statuses(execution) == {
        "ping.localhost": E.MATCHED, "ping.gateway": E.MATCHED,
        "ping.internet": E.NOT_MATCHED, "ping.google.com": E.NOT_MATCHED,
    }


def test_net_006_total_loss_is_never_partial(make_context, make_ping):
    execution = execute_rules(make_context(pings=(silent(make_ping, "gateway"),)), NET_006)

    assert statuses(execution) == {"ping.gateway": E.NOT_MATCHED}
    assert execution.findings == ()


def test_net_006_and_net_004_do_not_both_match_the_same_gateway_ping(make_context, make_ping):
    context = make_context(pings=(silent(make_ping, "gateway"),))

    assert execute_rules(context, NET_006).findings == ()
    assert len(execute_rules(context, NET_004).findings) == 1


@pytest.mark.parametrize("changes", [
    {"sent": 4, "received": 4, "loss": 25.0},
    {"sent": 4, "received": 3, "loss": 0.0},
    # Snapshot validation does not tie the loss to the counts: replies with 100 % loss (Tech Lead).
    {"sent": 4, "received": 2, "loss": 100.0},
    {"reachable": False},
])
def test_net_006_contradictions_are_insufficient(make_context, make_ping, changes):
    execution = execute_rules(make_context(pings=(lossy(make_ping, "gateway", **changes),)), NET_006)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA


@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE)
def test_net_006_unusable_ping(make_context, make_result, status, code, expected):
    result = make_result("ping.internet", status, issues=((code, None),))

    execution = execute_rules(make_context(pings=(result,)), NET_006)

    assert statuses(execution) == {"ping.internet": expected}
    assert execution.findings == ()


def test_net_006_not_requested_is_not_applicable(make_context):
    execution = execute_rules(make_context(), NET_006)

    assert len(execution.evaluations) == 1
    assert execution.evaluations[0].status is E.NOT_APPLICABLE
    assert execution.evaluations[0].target is None


# NET_009


@pytest.mark.parametrize("name", ALL_TARGETS)
def test_net_009_icmp_errors_are_matched(make_context, make_ping, name):
    execution = execute_rules(make_context(pings=(silent(make_ping, name, icmp_errors=3),)), NET_009)

    assert statuses(execution) == {"ping." + name: E.MATCHED}
    finding = execution.findings[0]
    assert finding.finding_id == "NET_009." + name
    assert finding.title == "ICMP error messages reported by ping"
    assert finding.evidence[-1] == Evidence("ping." + name, "icmp_errors", 3, name)
    assert "not Echo Replies" in finding.description


def test_net_009_boundaries(make_context, make_ping):
    pings = (
        make_ping("localhost", icmp_errors=1),
        make_ping("gateway", icmp_errors=0),
        make_ping("internet", icmp_errors=None),
    )

    execution = execute_rules(make_context(pings=pings), NET_009)

    assert statuses(execution) == {
        "ping.localhost": E.MATCHED, "ping.gateway": E.NOT_MATCHED, "ping.internet": E.NOT_MATCHED,
    }
    assert len(execution.findings) == 1


def test_net_009_errors_do_not_need_total_loss_and_are_not_echo_replies(make_context, make_ping):
    execution = execute_rules(make_context(pings=(lossy(make_ping, "gateway", icmp_errors=1),)), NET_009)

    assert execution.evaluations[0].status is E.MATCHED


@pytest.mark.parametrize(("status", "code", "expected"), UNUSABLE)
def test_net_009_unusable_ping(make_context, make_result, status, code, expected):
    result = make_result("ping.gateway", status, issues=((code, None),))

    execution = execute_rules(make_context(pings=(result,)), NET_009)

    assert statuses(execution) == {"ping.gateway": expected}
    assert execution.findings == ()


def test_net_009_not_requested_is_not_applicable(make_context):
    execution = execute_rules(make_context(), NET_009)

    assert execution.evaluations[0].status is E.NOT_APPLICABLE


# Determinism and read-only behavior


@pytest.mark.parametrize("rule", [NET_001, NET_005, NET_006, NET_009])
def test_new_rules_are_deterministic_and_leave_the_snapshot_unchanged(make_context, make_ping, rule):
    pings = (
        silent(make_ping, "localhost", icmp_errors=1), lossy(make_ping, "gateway", icmp_errors=1),
        silent(make_ping, "internet"), lossy(make_ping, "google.com"),
    )
    context = make_context(pings=pings)
    original = copy.deepcopy(context.snapshot)

    first = execute_rules(context, rule)
    second = execute_rules(context, rule)

    assert first == second
    assert context.snapshot == original


def test_net_001_reachable_true_without_replies_is_contradictory(make_context, make_ping):
    execution = execute_rules(make_context(pings=(silent(make_ping, "localhost", reachable=True),)), NET_001)

    assert execution.evaluations[0].status is E.INSUFFICIENT_DATA
