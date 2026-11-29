"""Unit tests for SEC_001 to SEC_003 - Socket Analysis (phase 16.7)."""

import copy

import pytest

from network_diagnostic.diagnostic_analysis.engine import RuleDefinition, execute_rules
from network_diagnostic.diagnostic_analysis.evidence import socket_target, sockets_evidence
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Severity
from network_diagnostic.diagnostic_analysis.rules.sockets import (
    classify_address, evaluate_ipv4_wildcard_socket, evaluate_ipv6_wildcard_socket, evaluate_non_loopback_socket,
)
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
RULES = {
    "SEC_001": evaluate_ipv4_wildcard_socket,
    "SEC_002": evaluate_ipv6_wildcard_socket,
    "SEC_003": evaluate_non_loopback_socket,
}


def tcp(address, port="80"):
    return ListeningSocket(protocol="tcp", state="LISTEN", local_address=address, local_port=port)


def udp(address, port="53"):
    return ListeningSocket(protocol="udp", state="UNCONN", local_address=address, local_port=port)


def run(rule_id, make_context, make_result, sockets):
    result = make_result("listening_sockets", S.COMPLETED, sockets)
    return execute_rules(make_context(listening_sockets=result), (RuleDefinition(rule_id, RULES[rule_id]),))


def run_result(rule_id, make_context, result):
    return execute_rules(make_context(listening_sockets=result), (RuleDefinition(rule_id, RULES[rule_id]),))


def statuses(execution):
    found = {}
    for evaluation in execution.evaluations:
        found[evaluation.target] = evaluation.status
    return found


# --- Address classes -----------------------------------------------------------------


@pytest.mark.parametrize("address,kind", [
    ("0.0.0.0", "wildcard_ipv4"), ("0.0.0.0%eth0", "wildcard_ipv4"),
    ("[::]", "wildcard_ipv6"), ("[::]%eth0", "wildcard_ipv6"), ("[::%eth0]", "wildcard_ipv6"),
    ("*", "ambiguous"), ("*%lo", "ambiguous"),
    ("127.0.0.1", "loopback"), ("127.1.2.3", "loopback"), ("[::1]", "loopback"),
    ("[::ffff:127.0.0.1]", "loopback"), ("[::ffff:0.0.0.0]", "mapped_wildcard"),
    ("192.0.2.1", "specific"), ("[2001:db8::1]", "specific"), ("[::ffff:192.0.2.1]", "specific"),
    ("[fe80::1%eth0]", "specific"), ("[fe80::1]%eth0", "specific"), ("169.254.1.1", "specific"),
    ("224.0.0.251", "group"), ("[ff02::fb]", "group"), ("255.255.255.255", "group"),
    ("", "invalid"), ("[::", "invalid"), ("[::]x", "invalid"), ("999.1.1.1", "invalid"), ("[zz::1]", "invalid"),
    ("abc", "invalid"), ("::", "wildcard_ipv6"),
])
def test_classify_address(address, kind):
    assert classify_address(address) == kind


# --- Matching ------------------------------------------------------------------------


def test_ipv4_wildcard_tcp_matches_only_sec_001(make_context, make_result):
    sockets = [tcp("0.0.0.0", "22")]
    first = run("SEC_001", make_context, make_result, sockets)
    second = run("SEC_002", make_context, make_result, sockets)
    third = run("SEC_003", make_context, make_result, sockets)

    assert statuses(first) == {"tcp:0.0.0.0:22": E.MATCHED}
    assert statuses(second) == {"tcp:0.0.0.0:22": E.NOT_MATCHED}
    assert statuses(third) == {"tcp:0.0.0.0:22": E.NOT_MATCHED}
    finding = first.findings[0]
    assert finding.rule_id == "SEC_001"
    assert finding.finding_id == "SEC_001.1"
    assert finding.severity is Severity.INFO
    assert finding.target == "tcp:0.0.0.0:22"
    assert "TCP" in finding.title
    fields = []
    for item in finding.evidence:
        fields.append(item.field)
    assert fields == ["protocol", "local_address", "local_port", "state"]


def test_ipv4_wildcard_with_scope_matches(make_context, make_result):
    execution = run("SEC_001", make_context, make_result, [tcp("0.0.0.0%eth0")])

    assert statuses(execution) == {"tcp:0.0.0.0%eth0:80": E.MATCHED}


def test_ipv6_wildcard_matches_only_sec_002_without_ipv4_claim(make_context, make_result):
    sockets = [tcp("[::]", "443")]
    second = run("SEC_002", make_context, make_result, sockets)

    assert statuses(second) == {"tcp:[::]:443": E.MATCHED}
    assert statuses(run("SEC_001", make_context, make_result, sockets)) == {"tcp:[::]:443": E.NOT_MATCHED}
    assert statuses(run("SEC_003", make_context, make_result, sockets)) == {"tcp:[::]:443": E.NOT_MATCHED}
    text = second.findings[0].description
    assert "also accepts IPv4 connections depends" in text
    assert "[::]" not in second.findings[0].title


def test_loopback_addresses_match_nothing(make_context, make_result):
    sockets = [tcp("127.0.0.1", "1"), tcp("[::1]", "2"), tcp("[::ffff:127.0.0.1]", "3")]
    for rule_id in RULES:
        execution = run(rule_id, make_context, make_result, sockets)
        assert execution.findings == ()
        assert set(statuses(execution).values()) == {E.NOT_MATCHED}


def test_ipv4_mapped_ipv6_is_specific_not_wildcard(make_context, make_result):
    sockets = [tcp("[::ffff:192.0.2.1]", "80"), tcp("[::ffff:0.0.0.0]", "81")]

    third = run("SEC_003", make_context, make_result, sockets)
    assert statuses(third) == {"tcp:[::ffff:192.0.2.1]:80": E.MATCHED, "tcp:[::ffff:0.0.0.0]:81": E.NOT_MATCHED}
    assert run("SEC_001", make_context, make_result, sockets).findings == ()
    assert run("SEC_002", make_context, make_result, sockets).findings == ()


def test_specific_non_loopback_matches_sec_003_only(make_context, make_result):
    sockets = [tcp("192.0.2.10", "8080")]
    third = run("SEC_003", make_context, make_result, sockets)

    assert statuses(third) == {"tcp:192.0.2.10:8080": E.MATCHED}
    assert run("SEC_001", make_context, make_result, sockets).findings == ()
    assert run("SEC_002", make_context, make_result, sockets).findings == ()
    assert "not a loopback" in third.findings[0].description


def test_link_local_with_scope_matches_sec_003(make_context, make_result):
    sockets = [tcp("[fe80::1%eth0]", "22"), udp("[fe80::2]%eth0", "5353")]
    execution = run("SEC_003", make_context, make_result, sockets)

    assert set(statuses(execution).values()) == {E.MATCHED}
    assert len(execution.findings) == 2


def test_multicast_binding_is_not_matched(make_context, make_result):
    execution = run("SEC_003", make_context, make_result, [udp("224.0.0.251", "5353")])

    assert statuses(execution) == {"udp:224.0.0.251:5353": E.NOT_MATCHED}
    assert execution.findings == ()


# --- TCP and UDP ---------------------------------------------------------------------


def test_udp_wildcard_is_described_as_bound(make_context, make_result):
    execution = run("SEC_001", make_context, make_result, [udp("0.0.0.0", "68")])
    finding = execution.findings[0]

    assert "UDP socket bound" in finding.title
    assert "listening" not in finding.title
    assert "not a connection-accepting service" in finding.description


def test_same_port_different_protocols_are_separate_targets(make_context, make_result):
    execution = run("SEC_001", make_context, make_result, [tcp("0.0.0.0", "53"), udp("0.0.0.0", "53")])

    assert statuses(execution) == {"tcp:0.0.0.0:53": E.MATCHED, "udp:0.0.0.0:53": E.MATCHED}
    titles = []
    for finding in execution.findings:
        titles.append(finding.title)
    assert titles == [
        "TCP socket listening on the IPv4 wildcard address", "UDP socket bound to the IPv4 wildcard address",
    ]


def test_tcp_not_listening_and_udp_connected_are_not_applicable(make_context, make_result):
    sockets = [
        ListeningSocket(protocol="tcp", state="ESTAB", local_address="0.0.0.0", local_port="1"),
        ListeningSocket(protocol="udp", state="ESTAB", local_address="0.0.0.0", local_port="2"),
    ]
    execution = run("SEC_001", make_context, make_result, sockets)

    assert set(statuses(execution).values()) == {E.NOT_APPLICABLE}
    assert execution.findings == ()
    for evaluation in execution.evaluations:
        assert evaluation.reason


def test_unknown_protocol_is_insufficient(make_context, make_result):
    sockets = [ListeningSocket(protocol="sctp", state="LISTEN", local_address="0.0.0.0", local_port="1")]
    execution = run("SEC_001", make_context, make_result, sockets)

    assert statuses(execution) == {"sctp:0.0.0.0:1": E.INSUFFICIENT_DATA}
    assert execution.findings == ()


# --- Ambiguous and invalid families --------------------------------------------------


@pytest.mark.parametrize("address", ["*", "*%lo"])
def test_bare_wildcard_is_never_guessed(make_context, make_result, address):
    for rule_id in RULES:
        execution = run(rule_id, make_context, make_result, [tcp(address, "22")])
        assert list(statuses(execution).values()) == [E.INSUFFICIENT_DATA]
        assert execution.findings == ()
        assert execution.evaluations[0].reason


def test_port_star_does_not_prevent_matching(make_context, make_result):
    execution = run("SEC_001", make_context, make_result, [udp("0.0.0.0", "*")])

    assert statuses(execution) == {"udp:0.0.0.0:*": E.MATCHED}
    assert execution.findings[0].finding_id == "SEC_001.1"


def test_socket_without_target_is_insufficient_collection_level(make_context, make_result):
    sockets = [ListeningSocket(protocol="tcp", state="LISTEN", local_address=None, local_port="22")]
    execution = run("SEC_001", make_context, make_result, sockets)

    assert statuses(execution) == {"listening_sockets": E.INSUFFICIENT_DATA}
    assert execution.findings == ()


# --- Several sockets, duplicates, identification -------------------------------------


def test_several_addresses_are_identified_per_target(make_context, make_result):
    sockets = [tcp("0.0.0.0", "22"), tcp("127.0.0.1", "631"), tcp("[::]", "22"), tcp("192.0.2.5", "25")]
    execution = run("SEC_001", make_context, make_result, sockets)

    assert statuses(execution) == {
        "tcp:0.0.0.0:22": E.MATCHED, "tcp:127.0.0.1:631": E.NOT_MATCHED,
        "tcp:[::]:22": E.NOT_MATCHED, "tcp:192.0.2.5:25": E.NOT_MATCHED,
    }
    assert len(execution.findings) == 1
    assert execution.findings[0].target == "tcp:0.0.0.0:22"


def test_finding_ids_use_position_and_are_valid(make_context, make_result):
    sockets = [tcp("127.0.0.1", "1"), tcp("[fe80::1%eth0]", "2"), tcp("192.0.2.2", "3")]
    execution = run("SEC_003", make_context, make_result, sockets)

    ids = []
    for finding in execution.findings:
        ids.append(finding.finding_id)
    assert ids == ["SEC_003.2", "SEC_003.3"]


def test_duplicate_targets_are_evaluated_once_without_repeated_evidence(make_context, make_result):
    sockets = [tcp("0.0.0.0", "22"), tcp("0.0.0.0", "22"), tcp("0.0.0.0", "22")]
    execution = run("SEC_001", make_context, make_result, sockets)

    assert len(execution.evaluations) == 1
    assert len(execution.findings) == 1
    assert len(execution.findings[0].evidence) == 4


def test_finding_evidence_comes_from_socket_evidence(make_context, make_result):
    result = make_result("listening_sockets", S.COMPLETED, [tcp("0.0.0.0", "22")])
    execution = run_result("SEC_001", make_context, result)
    available = sockets_evidence(result)

    for item in execution.findings[0].evidence:
        assert item in available
        assert item.target == socket_target(result.value[0])


# --- Collection states ---------------------------------------------------------------


def test_empty_successful_collection_is_not_matched(make_context):
    for rule_id in RULES:
        execution = execute_rules(make_context(), (RuleDefinition(rule_id, RULES[rule_id]),))
        assert statuses(execution) == {"listening_sockets": E.NOT_MATCHED}
        assert execution.findings == ()


def test_not_requested_is_not_applicable(make_context, make_result):
    result = make_result("listening_sockets", S.NOT_COLLECTED, issues=(("not_requested", None),))
    for rule_id in RULES:
        execution = run_result(rule_id, make_context, result)
        assert statuses(execution) == {"listening_sockets": E.NOT_APPLICABLE}
        assert execution.findings == ()


def test_failed_collection_is_insufficient_without_findings(make_context, make_result):
    result = make_result("listening_sockets", S.FAILED, issues=(("command_failed", None),))
    for rule_id in RULES:
        execution = run_result(rule_id, make_context, result)
        assert statuses(execution) == {"listening_sockets": E.INSUFFICIENT_DATA}
        assert execution.findings == ()
        assert execution.evaluations[0].reason


def test_time_budget_exhausted_is_insufficient(make_context, make_result):
    result = make_result("listening_sockets", S.NOT_COLLECTED, issues=(("time_budget_exhausted", None),))
    execution = run_result("SEC_001", make_context, result)

    assert statuses(execution) == {"listening_sockets": E.INSUFFICIENT_DATA}


def test_unsupported_platform_is_not_applicable(make_context, make_result):
    result = make_result("listening_sockets", S.UNSUPPORTED, issues=(("unsupported_platform", None),))
    execution = run_result("SEC_001", make_context, result)

    assert statuses(execution) == {"listening_sockets": E.NOT_APPLICABLE}


# --- Determinism and purity ----------------------------------------------------------


def test_rules_are_deterministic_and_do_not_modify_snapshot(make_context, make_result):
    sockets = [tcp("0.0.0.0", "22"), udp("[::]", "53"), tcp("192.0.2.1", "25")]
    result = make_result("listening_sockets", S.COMPLETED, sockets)
    context = make_context(listening_sockets=result)
    before = copy.deepcopy(context.snapshot)
    definitions = (
        RuleDefinition("SEC_001", evaluate_ipv4_wildcard_socket),
        RuleDefinition("SEC_002", evaluate_ipv6_wildcard_socket),
        RuleDefinition("SEC_003", evaluate_non_loopback_socket),
    )

    first = execute_rules(context, definitions)
    second = execute_rules(context, definitions)

    assert first.evaluations == second.evaluations
    assert first.findings == second.findings
    assert context.snapshot == before
    ids = []
    for finding in first.findings:
        ids.append(finding.finding_id)
    assert ids == ["SEC_001.1", "SEC_002.2", "SEC_003.3"]

