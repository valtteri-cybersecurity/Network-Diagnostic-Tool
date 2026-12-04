"""Stable finding identity (phase 16.10.1): FindingKey, discriminators and key uniqueness.

A finding_id is a report-local reference and may contain list positions. The key
(rule_id, target, discriminator) identifies the same observed situation again
when the snapshot is analysed again, also when its collections were reordered.
"""

import copy
import dataclasses
import os
import subprocess
import sys
from enum import Enum
from pathlib import Path

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.evidence import socket_target, sockets_evidence
from network_diagnostic.diagnostic_analysis.models import (
    MAX_DISCRIMINATOR_LENGTH, MAX_IDENTIFIER_LENGTH, MAX_TARGET_LENGTH, AnalysisReport, DiagnosticConclusion,
    DiagnosticFinding, EvaluationStatus, Evidence, EvidenceStrength, FindingKey, RuleEvaluation, RuleResult, Severity,
)
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_VERSION
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
    NetworkInterface, TrafficCounters,
)
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, CollectionStatus

S = CollectionStatus
E = EvaluationStatus
SNAPSHOT_ID = "3f2b8c1e-9d4a-4b6e-8f10-2a7c5d9e1b34"
TESTS_DIRECTORY = str(Path(__file__).resolve().parent)

CLOSED_CODE_SET = tuple(COLLECTION_ISSUE_MESSAGES)
DISCRIMINATOR_POLICY = {
    "SYS_001": CLOSED_CODE_SET, "SYS_002": CLOSED_CODE_SET, "SYS_003": CLOSED_CODE_SET,
    "SYS_004": CLOSED_CODE_SET, "SYS_005": None, "SYS_006": None,
    "NET_001": None, "NET_004": None, "NET_005": None, "NET_006": None, "NET_009": None,
    "DNS_001": None, "DNS_002": None, "DNS_004": ("no_nameserver", "nameserver_limit"), "DNS_005": None,
    "DNS_006": None, "DNS_007": None, "DNS_008": ("ipv4", "ipv6"),
    "LINK_001": None, "LINK_002": None, "LINK_003": None, "LINK_004": None,
    "SEC_001": None, "SEC_002": None, "SEC_003": None,
    "IFACE_001": None, "IFACE_002": None, "IFACE_003": None,
    "IP_001": None, "IP_002": None, "IP_003": None, "IP_004": None,
    "ROUTE_001": None, "ROUTE_002": None, "ROUTE_003": None, "ROUTE_004": None, "ROUTE_005": None,
    "ROUTE_006": None,
}


class PlainEnum(Enum):
    FIRST = "first"


class TextEnum(str, Enum):
    FIRST = "first"


class TextSubclass(str):
    pass


# --- Snapshot builders -----------------------------------------------------------------


def counters(errors=0, dropped=0):
    return TrafficCounters(bytes=100, packets=10, errors=errors, dropped=dropped)


def link(index, name, admin, lower, rx=None, tx=None):
    source = None
    if rx is not None or tx is not None:
        source = "stats64"
    return InterfaceStatistics(
        interface_index=index, interface_name=name, administrative_up=admin, lower_up=lower,
        operational_state="DOWN", rx=rx, tx=tx, statistics_source=source,
    )


def statistics_section(make_result, interfaces):
    return make_result(
        "interface_statistics", S.COMPLETED, InterfaceStatisticsReport(interfaces=list(interfaces)),
    )


def addresses_section(make_result, interfaces):
    return make_result("local_addresses", S.COMPLETED, LocalIpConfiguration(interfaces=list(interfaces)))


def link_local_interface(index, name, address):
    return InterfaceAddresses(index, name, [LocalAddress(4, address, 16, "link")])


def tcp_socket(address, port):
    return ListeningSocket(protocol="tcp", state="LISTEN", local_address=address, local_port=port)


def sockets_section(make_result, sockets):
    return make_result("listening_sockets", S.COMPLETED, list(sockets))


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


def failed_lookup(make_result, name, ipv4_code, ipv6_code):
    return make_result("dns.addresses:" + name, S.FAILED, issues=((ipv4_code, "ipv4"), (ipv6_code, "ipv6")))


def silent_ping(make_ping, target, address_family=None):
    return make_ping(target, received=0, loss=100.0, reachable=False, loss_status=PacketLossStatus.TOTAL_LOSS,
                     address_family=address_family)


def lossy_ping(make_ping, target):
    return make_ping(
        target, sent=3, received=2, loss=33.33, icmp_errors=1, loss_status=PacketLossStatus.PARTIAL_LOSS,
    )


def reversed_list(items):
    result = list(items)
    result.reverse()
    return result


def rich_sections(make_result, make_ping, flip=False, extra=False):
    """Many findings of many rules; flip reverses every reorderable collection, extra adds unrelated items."""
    interfaces = [
        link(1, "lo", False, False),
        link(2, "eth0", True, False, rx=counters(errors=3), tx=counters(dropped=2)),
        link(3, "wlan0", True, True, tx=counters(errors=1)),
    ]
    local = [
        InterfaceAddresses(1, "lo", [LocalAddress(4, "127.0.0.1", 8, "host")]),
        link_local_interface(2, "eth0", "169.254.3.4"),
        link_local_interface(3, "wlan0", "169.254.9.9"),
    ]
    sockets = [
        tcp_socket("0.0.0.0", "22"), tcp_socket("[::]", "80"), tcp_socket("192.0.2.5", "443"),
        ListeningSocket(protocol="udp", state="UNCONN", local_address="127.0.0.1", local_port="53"),
    ]
    lookups = [
        lookup(make_result, "example.org", ["192.0.2.80"], []),
        lookup(make_result, "example.edu", ["192.0.2.81"], []),
        failed_lookup(make_result, "example.net", "command_timeout", "command_execution_failed"),
    ]
    pings = [silent_ping(make_ping, "localhost", address_family=4), silent_ping(make_ping, "gateway"), lossy_ping(make_ping, "internet")]
    if extra:
        interfaces.append(link(4, "eth9", True, True, rx=counters(errors=7)))
        local.append(link_local_interface(4, "eth9", "169.254.7.7"))
        sockets.append(tcp_socket("192.0.2.9", "8080"))
        lookups.append(lookup(make_result, "example.io", ["192.0.2.82"], ["2001:db8::82"], partial=False))
        pings.append(lossy_ping(make_ping, "google.com"))
    if flip:
        interfaces = reversed_list(interfaces)
        local = reversed_list(local)
        sockets = reversed_list(sockets)
        lookups = reversed_list(lookups)
        pings = reversed_list(pings)
    query = DnsQueryResult(hostname="example.com", execution_status=ExecutionStatus.COMPLETED, resolved=False)
    latency = DnsLatencyResult(
        hostname="example.com", execution_status=ExecutionStatus.COMPLETED, dns_status="SERVFAIL",
        resolved=False, answer_count=0,
    )
    return {
        "interface_statistics": statistics_section(make_result, interfaces),
        "local_addresses": addresses_section(make_result, local),
        "listening_sockets": sockets_section(make_result, sockets),
        "dns_addresses": tuple(lookups),
        "pings": tuple(pings),
        "dns_query": make_result("dns.query", S.COMPLETED, query),
        "dns_latency": make_result("dns.latency", S.COMPLETED, latency),
        "dns_configuration": make_result(
            "dns_configuration", S.COMPLETED, DnsConfiguration(
                resolv_conf_source="/etc/resolv.conf", nameservers=[], search_domains=[], rejected_nameserver_count=0,
            ),
        ),
    }


def analyze(make_context, **sections):
    return analyze_snapshot(make_context(**sections).snapshot)


def rich_report(make_context, make_result, make_ping, **options):
    return analyze(make_context, **rich_sections(make_result, make_ping, **options))


# --- Key helpers (no lambda, no ternary) ------------------------------------------------


def key_tuple(report):
    keys = []
    for finding in report.findings:
        keys.append(finding.key)
    return tuple(keys)


def key_set(report):
    return set(key_tuple(report))


def sorted_key_texts(report):
    texts = []
    for key in key_tuple(report):
        texts.append(repr(key))
    texts.sort()
    return texts


def ids_by_key(report):
    found = {}
    for finding in report.findings:
        found[finding.key] = finding.finding_id
    return found


def findings_of(report, rule_id):
    found = []
    for finding in report.findings:
        if finding.rule_id == rule_id:
            found.append(finding)
    return found


def keys_of_rule(report, rule_id):
    keys = []
    for finding in findings_of(report, rule_id):
        keys.append(finding.key)
    return keys


# --- Finding builders for validation tests --------------------------------------------


def make_finding(finding_id="F.1", rule_id="R_001", target=None, discriminator=None, **changes):
    values = {
        "finding_id": finding_id, "rule_id": rule_id, "category": "test", "severity": Severity.INFO,
        "title": "A title", "description": "A description.", "target": target, "discriminator": discriminator,
        "evidence": (Evidence("snapshot", "value", 1),),
    }
    values.update(changes)
    return DiagnosticFinding(**values)


def matched(rule_id="R_001", target=None):
    return RuleEvaluation(rule_id, E.MATCHED, target)


def build_report(findings=(), evaluations=(), conclusions=()):
    return AnalysisReport(
        snapshot_id=SNAPSHOT_ID, ruleset_version="1.0.0", findings=tuple(findings),
        evaluations=tuple(evaluations), conclusions=tuple(conclusions),
    )


# === 1. FindingKey ======================================================================

VALID_TARGETS = (
    "eth0", "tcp:[::]:22", "dns.addresses:example.com", "a" * MAX_TARGET_LENGTH, "!", "~", "!~", "a%b", "[::1]",
)
INVALID_TARGET_TEXTS = (
    "", "a" * (MAX_TARGET_LENGTH + 1), "a b", " a", "a ", "a\tb", "a\nb", "a\rb", "a\x00b", "a\x1fb", "a\x7fb",
    "a\x85b", "a b", "a b", "a‮b", "a​b", "a\xa0b", "a\ud800b", "aéb", "١", "a﻿b",
)
INVALID_NON_TEXT = (1, 0, True, False, 1.5, b"x", ("x",), PlainEnum.FIRST, TextEnum.FIRST)
VALID_DISCRIMINATORS = (
    "a", "A9", "ipv4", "no_nameserver", "command_timeout", "a.b:c-d_e", "a" * MAX_DISCRIMINATOR_LENGTH, "0", "-", ".",
)
INVALID_DISCRIMINATOR_TEXTS = (
    "", "a" * (MAX_DISCRIMINATOR_LENGTH + 1), "a b", " a", "a\n", "a\x00", "a\x7f", "a/b", "a%b", "a[b", "a!b",
    "é", "a‮b", "a​b", "a\ud800b", "a١", "a b",
)


def test_limits_are_the_documented_values():
    assert MAX_DISCRIMINATOR_LENGTH == 64
    assert MAX_TARGET_LENGTH == 268
    assert MAX_IDENTIFIER_LENGTH == 128


def test_key_has_optional_target_and_discriminator():
    key = FindingKey("SYS_001")

    assert key.rule_id == "SYS_001"
    assert key.target is None
    assert key.discriminator is None
    assert FindingKey("SYS_001", "dns.query", "command_timeout") == FindingKey(
        rule_id="SYS_001", target="dns.query", discriminator="command_timeout",
    )


@pytest.mark.parametrize("target", VALID_TARGETS)
def test_valid_targets_are_accepted(target):
    assert FindingKey("R_001", target).target == target


@pytest.mark.parametrize("target", INVALID_TARGET_TEXTS)
def test_invalid_target_texts_are_rejected(target):
    with pytest.raises(ValueError):
        FindingKey("R_001", target)


@pytest.mark.parametrize("target", INVALID_NON_TEXT)
def test_non_text_targets_are_rejected(target):
    with pytest.raises(ValueError):
        FindingKey("R_001", target)


def test_target_length_boundary():
    FindingKey("R_001", "a" * MAX_TARGET_LENGTH)
    with pytest.raises(ValueError):
        FindingKey("R_001", "a" * (MAX_TARGET_LENGTH + 1))


@pytest.mark.parametrize("discriminator", VALID_DISCRIMINATORS)
def test_valid_discriminators_are_accepted(discriminator):
    assert FindingKey("R_001", None, discriminator).discriminator == discriminator


@pytest.mark.parametrize("discriminator", INVALID_DISCRIMINATOR_TEXTS)
def test_invalid_discriminator_texts_are_rejected(discriminator):
    with pytest.raises(ValueError):
        FindingKey("R_001", None, discriminator)


@pytest.mark.parametrize("discriminator", INVALID_NON_TEXT)
def test_non_text_discriminators_are_rejected(discriminator):
    with pytest.raises(ValueError):
        FindingKey("R_001", None, discriminator)


def test_discriminator_length_boundary():
    FindingKey("R_001", None, "a" * MAX_DISCRIMINATOR_LENGTH)
    with pytest.raises(ValueError):
        FindingKey("R_001", None, "a" * (MAX_DISCRIMINATOR_LENGTH + 1))


def test_discriminator_must_be_an_exact_str():
    with pytest.raises(ValueError):
        FindingKey("R_001", None, TextSubclass("abc"))
    with pytest.raises(ValueError):
        FindingKey("R_001", None, TextEnum.FIRST)


def test_rule_id_follows_the_identifier_rules_and_boundaries():
    FindingKey("a" * MAX_IDENTIFIER_LENGTH)
    FindingKey("A.b:c-d_9")
    for rule_id in ("", "a" * (MAX_IDENTIFIER_LENGTH + 1), "a b", "a/b", "é", "a\n", "a‮b", "a\ud800b"):
        with pytest.raises(ValueError):
            FindingKey(rule_id)


@pytest.mark.parametrize("rule_id", (None,) + INVALID_NON_TEXT)
def test_rule_id_must_be_text(rule_id):
    with pytest.raises(ValueError):
        FindingKey(rule_id)


def test_rule_id_must_be_an_exact_str():
    with pytest.raises(ValueError):
        FindingKey(TextSubclass("R_001"))


def test_none_empty_and_the_text_none_are_three_different_things():
    assert FindingKey("R_001", None) != FindingKey("R_001", "None")
    assert FindingKey("R_001", None, None) != FindingKey("R_001", None, "None")
    assert len({FindingKey("R_001", None), FindingKey("R_001", "None")}) == 2
    assert len({FindingKey("R_001", None, None), FindingKey("R_001", None, "None")}) == 2
    with pytest.raises(ValueError):
        FindingKey("R_001", "")
    with pytest.raises(ValueError):
        FindingKey("R_001", None, "")


def test_key_equality_and_hash_follow_the_fields():
    first = FindingKey("R_001", "eth0", "ipv4")
    same = FindingKey("R_001", "eth0", "ipv4")

    assert first == same
    assert hash(first) == hash(same)
    assert len({first, same}) == 1
    assert first != FindingKey("R_002", "eth0", "ipv4")
    assert first != FindingKey("R_001", "eth1", "ipv4")
    assert first != FindingKey("R_001", "eth0", "ipv6")
    assert first != FindingKey("R_001", "eth0")
    assert first != ("R_001", "eth0", "ipv4")
    assert first != "R_001"
    table = {first: "value"}
    assert table[same] == "value"


def test_key_is_immutable():
    key = FindingKey("R_001", "eth0")
    for name in ("rule_id", "target", "discriminator"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(key, name, "other")
    with pytest.raises(dataclasses.FrozenInstanceError):
        key.discriminator = "x"
    assert key == FindingKey("R_001", "eth0")


def test_key_is_not_orderable():
    first = FindingKey("A_001")
    second = FindingKey("B_001")

    for operation in ("lt", "le", "gt", "ge"):
        with pytest.raises(TypeError):
            if operation == "lt":
                first < second
            elif operation == "le":
                first <= second
            elif operation == "gt":
                first > second
            else:
                first >= second
    with pytest.raises(TypeError):
        sorted([second, first])


def test_every_snapshot_issue_code_is_a_valid_discriminator():
    for code in COLLECTION_ISSUE_MESSAGES:
        assert FindingKey("SYS_001", "dns.query", code).discriminator == code


# === 2. DiagnosticFinding ===============================================================


def test_finding_key_is_derived_from_its_fields():
    finding = make_finding(rule_id="DNS_008", target="dns.addresses:example.com", discriminator="ipv6")

    assert finding.key == FindingKey("DNS_008", "dns.addresses:example.com", "ipv6")
    assert finding.key == FindingKey(finding.rule_id, finding.target, finding.discriminator)
    assert type(finding.key) is FindingKey


def test_discriminator_defaults_to_none_and_is_the_last_field():
    finding = make_finding()
    names = []
    for field in dataclasses.fields(DiagnosticFinding):
        names.append(field.name)

    assert finding.discriminator is None
    assert finding.key == FindingKey("R_001", None, None)
    assert names[-1] == "discriminator"
    assert names[-2] == "target"
    assert "key" not in names


def test_old_keyword_and_positional_constructions_still_work():
    evidence = (Evidence("snapshot", "value", 1),)

    keyword = DiagnosticFinding(
        finding_id="F.1", rule_id="R_001", category="test", severity=Severity.INFO, title="T", description="D",
        evidence=evidence, target="eth0",
    )
    positional = DiagnosticFinding("F.1", "R_001", "test", Severity.INFO, "T", "D", evidence, "eth0")

    assert keyword == positional
    assert keyword.discriminator is None
    assert keyword.key == FindingKey("R_001", "eth0")


def test_key_is_a_read_only_derived_property():
    finding = make_finding(target="eth0", discriminator="ipv4")

    with pytest.raises(AttributeError):
        finding.key = FindingKey("OTHER")
    changed = dataclasses.replace(finding, discriminator="ipv6")
    assert changed.key == FindingKey("R_001", "eth0", "ipv6")
    assert finding.key == FindingKey("R_001", "eth0", "ipv4")
    assert "key" not in dataclasses.asdict(finding)


@pytest.mark.parametrize("discriminator", INVALID_DISCRIMINATOR_TEXTS)
def test_finding_rejects_an_invalid_discriminator(discriminator):
    with pytest.raises(ValueError):
        make_finding(discriminator=discriminator)


@pytest.mark.parametrize("discriminator", INVALID_NON_TEXT)
def test_finding_rejects_a_non_text_discriminator(discriminator):
    with pytest.raises(ValueError):
        make_finding(discriminator=discriminator)


def test_finding_rejects_a_discriminator_that_is_a_str_subclass():
    with pytest.raises(ValueError):
        make_finding(discriminator=TextSubclass("abc"))


@pytest.mark.parametrize("target", INVALID_TARGET_TEXTS)
def test_finding_rejects_a_target_that_is_not_printable_ascii(target):
    with pytest.raises(ValueError):
        make_finding(target=target)


@pytest.mark.parametrize("target", VALID_TARGETS)
def test_finding_accepts_printable_ascii_targets(target):
    assert make_finding(target=target).key.target == target


def test_finding_discriminator_boundary():
    assert make_finding(discriminator="a" * MAX_DISCRIMINATOR_LENGTH).discriminator == "a" * 64
    with pytest.raises(ValueError):
        make_finding(discriminator="a" * (MAX_DISCRIMINATOR_LENGTH + 1))


# === 3. RuleResult and AnalysisReport ===================================================


def test_rule_result_rejects_two_findings_with_one_key_even_with_different_ids():
    first = make_finding("F.1", target="eth0")
    second = make_finding("F.2", target="eth0")

    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=(matched(target="eth0"),), findings=(first, second))

    assert "finding key must be unique within a rule result" in str(caught.value)


def test_rule_result_rejects_two_untargeted_findings_without_discriminators():
    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=(matched(),), findings=(make_finding("F.1"), make_finding("F.2")))

    assert "finding key must be unique within a rule result" in str(caught.value)


def test_rule_result_accepts_one_rule_and_target_with_different_discriminators():
    first = make_finding("F.1", target="eth0", discriminator="ipv4")
    second = make_finding("F.2", target="eth0", discriminator="ipv6")

    result = RuleResult(evaluations=(matched(target="eth0"),), findings=(first, second))

    assert result.findings == (first, second)
    assert first.key != second.key


def test_rule_result_accepts_a_discriminator_next_to_none_for_the_same_target():
    first = make_finding("F.1", target="eth0")
    second = make_finding("F.2", target="eth0", discriminator="ipv6")

    assert len(RuleResult(evaluations=(matched(target="eth0"),), findings=(first, second)).findings) == 2


def test_rule_result_accepts_one_discriminator_on_different_targets():
    first = make_finding("F.1", target="eth0", discriminator="ipv4")
    second = make_finding("F.2", target="eth1", discriminator="ipv4")

    result = RuleResult(evaluations=(matched(target="eth0"), matched(target="eth1")), findings=(first, second))

    assert len(result.findings) == 2


def test_rule_result_still_rejects_a_repeated_finding_id():
    first = make_finding("F.1", target="eth0", discriminator="ipv4")
    second = make_finding("F.1", target="eth0", discriminator="ipv6")

    with pytest.raises(ValueError) as caught:
        RuleResult(evaluations=(matched(target="eth0"),), findings=(first, second))

    assert "finding_id must be unique within a rule result" in str(caught.value)


def test_rule_result_still_requires_a_matched_evaluation_for_the_finding():
    finding = make_finding("F.1", target="eth0", discriminator="ipv4")

    with pytest.raises(ValueError):
        RuleResult(evaluations=(RuleEvaluation("R_001", E.NOT_MATCHED, "eth0"),), findings=(finding,))
    with pytest.raises(ValueError):
        RuleResult(evaluations=(matched(target="eth1"),), findings=(finding,))
    with pytest.raises(ValueError):
        RuleResult(evaluations=(matched(target="eth0"),), findings=())


def test_report_rejects_two_findings_with_one_key_even_with_different_ids():
    first = make_finding("F.1", target="eth0")
    second = make_finding("F.2", target="eth0")

    with pytest.raises(ValueError) as caught:
        build_report((first, second), (matched(target="eth0"),))

    assert "finding key must be unique within a report" in str(caught.value)


def test_report_accepts_the_same_target_for_different_rules():
    first = make_finding("F.1", rule_id="R_001", target="eth0")
    other_rule = make_finding("F.2", rule_id="R_002", target="eth0")

    report = build_report((first, other_rule), (matched("R_001", "eth0"), matched("R_002", "eth0")))

    assert key_tuple(report) == (FindingKey("R_001", "eth0"), FindingKey("R_002", "eth0"))


def test_report_accepts_one_rule_and_target_with_different_discriminators():
    first = make_finding("F.1", target="eth0", discriminator="ipv4")
    second = make_finding("F.2", target="eth0", discriminator="ipv6")

    report = build_report((first, second), (matched(target="eth0"),))

    assert key_tuple(report) == (FindingKey("R_001", "eth0", "ipv4"), FindingKey("R_001", "eth0", "ipv6"))


def test_report_still_rejects_a_repeated_finding_id():
    first = make_finding("F.1", target="eth0", discriminator="ipv4")
    second = make_finding("F.1", target="eth0", discriminator="ipv6")

    with pytest.raises(ValueError) as caught:
        build_report((first, second), (matched(target="eth0"),))

    assert "finding_id must be unique within a report" in str(caught.value)


def test_report_still_rejects_a_conclusion_that_refers_to_a_missing_finding():
    finding = make_finding("F.1", target="eth0", discriminator="ipv4")
    conclusion = DiagnosticConclusion(
        conclusion_id="C.1", description="A conclusion.", evidence_strength=EvidenceStrength.SUPPORTED,
        supporting_findings=("F.2",),
    )

    with pytest.raises(ValueError) as caught:
        build_report((finding,), (matched(target="eth0"),), (conclusion,))

    assert "a conclusion refers to a finding that is not in the report" in str(caught.value)


def test_report_accepts_a_conclusion_that_refers_to_a_present_finding():
    finding = make_finding("F.1", target="eth0", discriminator="ipv4")
    conclusion = DiagnosticConclusion(
        conclusion_id="C.1", description="A conclusion.", evidence_strength=EvidenceStrength.SUPPORTED,
        supporting_findings=("F.1",),
    )

    assert build_report((finding,), (matched(target="eth0"),), (conclusion,)).conclusions == (conclusion,)


def test_report_still_requires_a_matched_evaluation_for_the_finding():
    finding = make_finding("F.1", target="eth0", discriminator="ipv4")

    with pytest.raises(ValueError):
        build_report((finding,), (RuleEvaluation("R_001", E.NOT_MATCHED, "eth0"),))


# === 4. Determinism =====================================================================

IDENTITY_SCRIPT = """
import sys
sys.path.insert(0, sys.argv[1])
import conftest
import test_analysis_finding_identity as identity
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot

sections = identity.rich_sections(conftest.build_result, conftest.build_ping)
report = analyze_snapshot(conftest.build_context(**sections).snapshot)
print(repr(identity.key_tuple(report)))
print(repr(identity.sorted_key_texts(report)))
"""


def run_identity_script(hash_seed):
    environment = dict(os.environ)
    environment["PYTHONHASHSEED"] = hash_seed
    completed = subprocess.run(
        [sys.executable, "-c", IDENTITY_SCRIPT, TESTS_DIRECTORY], env=environment, capture_output=True,
        text=True, timeout=60, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout


def test_the_same_snapshot_gives_the_same_keys_every_time(make_context, make_result, make_ping):
    context = make_context(**rich_sections(make_result, make_ping))
    first = analyze_snapshot(context.snapshot)

    assert len(first.findings) > 20
    for _ in range(3):
        again = analyze_snapshot(context.snapshot)
        assert key_tuple(again) == key_tuple(first)
        assert again == first


def test_every_finding_of_a_report_has_a_distinct_key(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)

    assert len(key_set(report)) == len(report.findings)


@pytest.mark.real_processes
def test_keys_do_not_depend_on_the_python_hash_seed():
    first = run_identity_script("0")
    second = run_identity_script("123")
    third = run_identity_script("0")

    assert first == third
    assert first == second
    assert "FindingKey(rule_id='SYS_001'" in first


@pytest.mark.real_processes
def test_keys_of_this_process_equal_the_keys_printed_by_a_fresh_process(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)
    printed = run_identity_script("7").split("\n")

    assert printed[0] == repr(key_tuple(report))
    assert printed[1] == repr(sorted_key_texts(report))


def test_analysis_does_not_change_the_snapshot(make_context, make_result, make_ping):
    context = make_context(**rich_sections(make_result, make_ping))
    before = copy.deepcopy(context.snapshot)

    report = analyze_snapshot(context.snapshot)

    assert context.snapshot == before
    assert len(report.findings) > 0
    assert key_tuple(analyze_snapshot(before)) == key_tuple(report)


# === 5. Order independence ==============================================================


def test_reordering_collections_keeps_the_set_of_keys(make_context, make_result, make_ping):
    normal = rich_report(make_context, make_result, make_ping)
    flipped = rich_report(make_context, make_result, make_ping, flip=True)

    assert len(normal.findings) == len(flipped.findings)
    assert key_set(normal) == key_set(flipped)


def test_reordering_changes_finding_ids_but_not_keys(make_context, make_result, make_ping):
    normal = ids_by_key(rich_report(make_context, make_result, make_ping))
    flipped = ids_by_key(rich_report(make_context, make_result, make_ping, flip=True))

    assert set(normal) == set(flipped)
    changed_rules = set()
    for key in normal:
        if normal[key] != flipped[key]:
            changed_rules.add(key.rule_id)
    # Positions of interfaces, sockets and address lookups are part of their finding_id.
    for rule_id in ("LINK_002", "SEC_001", "SEC_003", "DNS_008", "SYS_001"):
        assert rule_id in changed_rules, rule_id


def test_reordering_changes_a_link_finding_id_but_not_its_key(make_context, make_result, make_ping):
    normal = ids_by_key(rich_report(make_context, make_result, make_ping))
    flipped = ids_by_key(rich_report(make_context, make_result, make_ping, flip=True))
    key = FindingKey("LINK_002", "wlan0")

    assert normal[key] == "LINK_002.3"
    assert flipped[key] == "LINK_002.1"
    assert key in normal
    assert key in flipped


def test_reordering_one_collection_at_a_time_keeps_the_keys(make_context, make_result, make_ping):
    base = key_set(rich_report(make_context, make_result, make_ping))
    flipped = rich_sections(make_result, make_ping, flip=True)
    normal = rich_sections(make_result, make_ping)
    for name in ("interface_statistics", "local_addresses", "listening_sockets", "dns_addresses", "pings"):
        sections = dict(normal)
        sections[name] = flipped[name]
        assert key_set(analyze(make_context, **sections)) == base, name


def test_adding_unrelated_items_does_not_change_other_keys(make_context, make_result, make_ping):
    base = key_set(rich_report(make_context, make_result, make_ping))
    extended = key_set(rich_report(make_context, make_result, make_ping, extra=True))
    added_targets = ("eth9", "tcp:192.0.2.9:8080", "ping.google.com", "dns.addresses:example.io")

    assert base < extended
    for key in extended - base:
        assert key.target in added_targets, key


def test_adding_unrelated_items_while_reordering_keeps_other_keys(make_context, make_result, make_ping):
    base = key_set(rich_report(make_context, make_result, make_ping))
    extended = key_set(rich_report(make_context, make_result, make_ping, extra=True, flip=True))

    assert base <= extended


# === 6. Rule groups =====================================================================


def test_the_policy_table_covers_exactly_the_registered_rules():
    registered = set()
    for rule in ANALYSIS_RULES:
        registered.add(rule.rule_id)

    assert len(registered) == 38
    assert set(DISCRIMINATOR_POLICY) == registered
    assert RULESET_VERSION == "0.9.1"


def test_every_finding_of_a_rich_report_follows_its_rules_policy(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)
    rules_seen = set()

    for finding in report.findings:
        rules_seen.add(finding.rule_id)
        allowed = DISCRIMINATOR_POLICY[finding.rule_id]
        if allowed is None:
            assert finding.discriminator is None, finding.finding_id
        else:
            assert finding.discriminator in allowed, finding.finding_id
    for rule_id in ("SYS_001", "DNS_004", "DNS_008", "LINK_001", "SEC_001", "IP_001", "NET_004", "DNS_001"):
        assert rule_id in rules_seen, rule_id


def test_one_operation_with_two_failure_codes_gives_two_keys_of_one_rule_and_target(
    make_context, make_result, make_ping,
):
    report = rich_report(make_context, make_result, make_ping)
    keys = keys_of_rule(report, "SYS_001")

    assert FindingKey("SYS_001", "dns.addresses:example.net", "command_timeout") in keys
    assert FindingKey("SYS_001", "dns.addresses:example.net", "command_execution_failed") in keys
    assert len(keys) == 2
    assert keys[0].rule_id == keys[1].rule_id
    assert keys[0].target == keys[1].target
    assert keys[0].discriminator != keys[1].discriminator


def test_dns_004_discriminators(make_context, make_result):
    empty = DnsConfiguration(resolv_conf_source="/etc/resolv.conf", nameservers=[], search_domains=[])
    many = DnsConfiguration(
        resolv_conf_source="/etc/resolv.conf", nameservers=["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"],
        search_domains=[],
    )

    first = analyze(make_context, dns_configuration=make_result("dns_configuration", S.COMPLETED, empty))
    second = analyze(make_context, dns_configuration=make_result("dns_configuration", S.COMPLETED, many))

    assert keys_of_rule(first, "DNS_004") == [FindingKey("DNS_004", "dns_configuration", "no_nameserver")]
    assert keys_of_rule(second, "DNS_004") == [FindingKey("DNS_004", "dns_configuration", "nameserver_limit")]


def test_dns_008_gives_ipv4_and_ipv6_keys_on_one_target(make_context, make_result):
    result = lookup(make_result, "example.com", [], [])

    report = analyze(make_context, dns_addresses=(result,))

    assert keys_of_rule(report, "DNS_008") == [
        FindingKey("DNS_008", "dns.addresses:example.com", "ipv4"),
        FindingKey("DNS_008", "dns.addresses:example.com", "ipv6"),
    ]
    assert findings_of(report, "DNS_008")[0].finding_id != findings_of(report, "DNS_008")[1].finding_id


def test_dns_008_key_is_stable_when_the_lookup_moves(make_context, make_result):
    first = lookup(make_result, "example.com", ["192.0.2.80"], [])
    second = lookup(make_result, "example.org", ["192.0.2.81"], [])

    normal = analyze(make_context, dns_addresses=(first, second))
    swapped = analyze(make_context, dns_addresses=(second, first))
    key = FindingKey("DNS_008", "dns.addresses:example.com", "ipv6")

    assert key_set(normal) == key_set(swapped)
    assert ids_by_key(normal)[key] != ids_by_key(swapped)[key]


SYSTEM_CODES = (
    ("command_execution_failed", S.FAILED, "SYS_001"),
    ("command_timeout", S.TIMEOUT, "SYS_001"),
    ("parsing_failed", S.FAILED, "SYS_001"),
    ("command_untrusted", S.UNAVAILABLE, "SYS_002"),
    ("command_permission_denied", S.FAILED, "SYS_003"),
    ("command_not_found", S.UNAVAILABLE, "SYS_004"),
    ("command_unavailable", S.UNAVAILABLE, "SYS_004"),
)


@pytest.mark.parametrize(("code", "status", "owner"), SYSTEM_CODES)
def test_system_findings_use_the_snapshot_issue_code_as_discriminator(make_context, make_result, code, status, owner):
    report = analyze(make_context, dns_query=make_result("dns.query", status, issues=((code, None),)))

    assert keys_of_rule(report, owner) == [FindingKey(owner, "dns.query", code)]
    for other in ("SYS_001", "SYS_002", "SYS_003", "SYS_004"):
        if other != owner:
            assert keys_of_rule(report, other) == []


def test_configuration_file_failure_codes_are_discriminators(make_context, make_result):
    missing = make_result("dns_configuration", S.UNAVAILABLE, issues=(("file_missing", None),))
    denied = make_result("dns_configuration", S.FAILED, issues=(("file_permission_denied", None),))

    first = analyze(make_context, dns_configuration=missing)
    second = analyze(make_context, dns_configuration=denied)

    assert keys_of_rule(first, "SYS_001") == [FindingKey("SYS_001", "dns_configuration", "file_missing")]
    assert keys_of_rule(second, "SYS_003") == [FindingKey("SYS_003", "dns_configuration", "file_permission_denied")]


def test_one_operation_with_several_codes_of_different_system_rules(make_context, make_result):
    result = failed_lookup(make_result, "example.com", "command_timeout", "command_permission_denied")

    report = analyze(make_context, dns_addresses=(result,))

    assert keys_of_rule(report, "SYS_001") == [FindingKey("SYS_001", "dns.addresses:example.com", "command_timeout")]
    assert keys_of_rule(report, "SYS_003") == [
        FindingKey("SYS_003", "dns.addresses:example.com", "command_permission_denied"),
    ]


def test_system_rules_without_codes_keep_no_discriminator(make_context, make_result):
    partial = lookup(make_result, "example.com", ["192.0.2.80"], [], partial=True)

    report = analyze(make_context, dns_addresses=(partial,), time_budget_seconds=5, time_budget_exhausted=True)

    assert keys_of_rule(report, "SYS_005") == [FindingKey("SYS_005")]
    assert keys_of_rule(report, "SYS_006") == [FindingKey("SYS_006", "dns.addresses:example.com")]
    assert keys_of_rule(report, "SYS_001") == [
        FindingKey("SYS_001", "dns.addresses:example.com", "command_timeout"),
    ]


def test_other_rules_have_no_discriminator_and_stable_targets(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)
    keys = key_set(report)

    assert FindingKey("LINK_001", "eth0") in keys
    assert FindingKey("LINK_002", "wlan0") in keys
    assert FindingKey("LINK_004", "eth0") in keys
    assert FindingKey("SEC_001", "tcp:0.0.0.0:22") in keys
    assert FindingKey("SEC_002", "tcp:[::]:80") in keys
    assert FindingKey("SEC_003", "tcp:192.0.2.5:443") in keys
    assert FindingKey("IP_001", "eth0") in keys
    assert FindingKey("NET_004", "ping.gateway") in keys
    assert FindingKey("NET_006", "ping.internet") in keys
    assert FindingKey("DNS_001", "dns.query") in keys
    assert FindingKey("DNS_006", "dns.latency") in keys
    assert FindingKey("IFACE_001", "eth0") in keys


def test_correlation_conclusions_reference_findings_that_map_to_one_key_each(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)
    finding_ids = {}
    for finding in report.findings:
        finding_ids[finding.finding_id] = finding
    conclusion_ids = []

    assert len(report.conclusions) >= 3
    for conclusion in report.conclusions:
        conclusion_ids.append(conclusion.conclusion_id)
        assert conclusion.conclusion_id.startswith("CORR_")
        assert len(conclusion.supporting_findings) == 2
        keys = []
        for finding_id in conclusion.supporting_findings + conclusion.contradicting_findings:
            assert finding_id in finding_ids
            keys.append(finding_ids[finding_id].key)
        assert len(set(keys)) == len(keys)
        for key in keys:
            matches = 0
            for finding in report.findings:
                if finding.key == key:
                    matches += 1
            assert matches == 1
    assert len(set(conclusion_ids)) == len(conclusion_ids)
    assert "CORR_003.name_lookup" in conclusion_ids
    assert "CORR_004.internet" in conclusion_ids


def test_conclusion_references_still_use_report_local_finding_ids(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)
    ids = {}
    for finding in report.findings:
        ids[finding.finding_id] = finding.key

    for conclusion in report.conclusions:
        if conclusion.conclusion_id == "CORR_004.internet":
            assert conclusion.supporting_findings == ("NET_006.internet", "NET_009.internet")
            assert ids["NET_006.internet"] == FindingKey("NET_006", "ping.internet")
            assert ids["NET_009.internet"] == FindingKey("NET_009", "ping.internet")


def test_all_four_correlation_families_still_reference_present_findings(make_context, make_result, make_ping):
    sections = rich_sections(make_result, make_ping)
    sections["local_addresses"] = addresses_section(make_result, [
        InterfaceAddresses(1, "lo", [LocalAddress(4, "127.0.0.1", 8, "host")]),
        InterfaceAddresses(2, "eth0", []),
    ])
    sections["interface_statistics"] = statistics_section(make_result, [
        link(1, "lo", False, False), link(2, "eth0", True, False),
    ])
    sections["pings"] = (
        silent_ping(make_ping, "localhost", address_family=4), lossy_ping(make_ping, "internet"), lossy_ping(make_ping, "google.com"),
    )

    report = analyze(make_context, **sections)
    families = set()
    present = set()
    for finding in report.findings:
        present.add(finding.finding_id)
    for conclusion in report.conclusions:
        families.add(conclusion.conclusion_id.partition(".")[0])
        for finding_id in conclusion.supporting_findings:
            assert finding_id in present

    assert families == {"CORR_001", "CORR_002", "CORR_003", "CORR_004"}
    assert len(key_set(report)) == len(report.findings)


# === 7. Socket target injectivity =======================================================


def colliding_sockets():
    return [
        ListeningSocket(protocol="tcp:1", state="LISTEN", local_address="::", local_port="22"),
        ListeningSocket(protocol="tcp", state="LISTEN", local_address="1::", local_port="22"),
    ]


def test_socket_target_of_the_two_colliding_rows_is_not_equal():
    first, second = colliding_sockets()

    assert socket_target(first) is None
    assert socket_target(second) == "tcp:1:::22"


def test_a_protocol_with_a_colon_is_untargeted_in_the_analysis(make_context, make_result):
    sockets = colliding_sockets()

    report = analyze(make_context, listening_sockets=sockets_section(make_result, sockets))

    targets = set()
    for evaluation in report.evaluations:
        if evaluation.rule_id.startswith("SEC_"):
            targets.add(evaluation.target)
    assert targets == {"tcp:1:::22", "listening_sockets"}
    for evaluation in report.evaluations:
        if evaluation.rule_id == "SEC_003" and evaluation.target == "listening_sockets":
            assert evaluation.status is E.INSUFFICIENT_DATA


def test_the_real_tcp_socket_keeps_its_own_sec_003_finding_and_evidence(make_context, make_result):
    report = analyze(make_context, listening_sockets=sockets_section(make_result, colliding_sockets()))

    sec_003 = findings_of(report, "SEC_003")
    assert len(sec_003) == 1
    finding = sec_003[0]
    assert finding.key == FindingKey("SEC_003", "tcp:1:::22")
    values = {}
    for item in finding.evidence:
        if item.operation_id == "listening_sockets" and item.target == "tcp:1:::22":
            values[item.field] = item.value
    assert values["protocol"] == "tcp"
    assert values["local_address"] == "1::"
    assert values["local_port"] == "22"


def test_untargeted_socket_is_counted_and_has_no_targeted_evidence(make_context, make_result):
    context = make_context(listening_sockets=sockets_section(make_result, colliding_sockets()))

    items = sockets_evidence(context.snapshot.listening_sockets)

    protocols = []
    untargeted_count = None
    for item in items:
        if item.field == "protocol":
            protocols.append((item.target, item.value))
        if item.field == "untargeted_socket_count":
            untargeted_count = item.value
    assert protocols == [("tcp:1:::22", "tcp")]
    assert untargeted_count == 1


def test_swapping_the_colliding_rows_gives_the_same_keys(make_context, make_result):
    first, second = colliding_sockets()

    normal = analyze(make_context, listening_sockets=sockets_section(make_result, [first, second]))
    swapped = analyze(make_context, listening_sockets=sockets_section(make_result, [second, first]))

    assert key_set(normal) == key_set(swapped)


# === 8. Regression guards ===============================================================

EXPECTED_SEVERITIES = (
    ("LINK_001", "eth0", Severity.INFO), ("LINK_002", "wlan0", Severity.INFO), ("LINK_004", "eth0", Severity.INFO),
    ("SEC_001", "tcp:0.0.0.0:22", Severity.INFO), ("SEC_003", "tcp:192.0.2.5:443", Severity.INFO),
    ("DNS_004", "dns_configuration", Severity.INFO), ("DNS_008", "dns.addresses:example.org", Severity.INFO),
    ("SYS_001", "dns.addresses:example.net", Severity.ERROR),
)


def test_severities_and_statuses_of_a_representative_snapshot_follow_the_ruleset(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)

    for rule_id, target, severity in EXPECTED_SEVERITIES:
        found = False
        for finding in report.findings:
            if finding.rule_id == rule_id and finding.target == target:
                assert finding.severity is severity, (rule_id, target)
                found = True
        assert found, (rule_id, target)
    assert report.ruleset_version == "0.9.1"
    statuses = {}
    for evaluation in report.evaluations:
        statuses[(evaluation.rule_id, evaluation.target)] = evaluation.status
    assert statuses[("LINK_001", "eth0")] is E.MATCHED
    assert statuses[("LINK_001", "lo")] is E.INSUFFICIENT_DATA
    assert statuses[("SEC_001", "tcp:[::]:80")] is E.NOT_MATCHED
    assert statuses[("DNS_008", "dns.addresses:example.net")] is E.INSUFFICIENT_DATA


def test_finding_ids_keep_their_documented_shape(make_context, make_result, make_ping):
    report = rich_report(make_context, make_result, make_ping)
    ids = ids_by_key(report)

    assert ids[FindingKey("DNS_004", "dns_configuration", "no_nameserver")] == "DNS_004.no_nameserver"
    assert ids[FindingKey("SYS_001", "dns.addresses:example.net", "command_timeout")] == "SYS_001.14.command_timeout"
    assert ids[FindingKey("NET_006", "ping.internet")] == "NET_006.internet"
    assert ids[FindingKey("DNS_001", "dns.query")] == "DNS_001.query"


def test_non_ascii_texts_outside_finding_targets_do_not_break_the_analysis(make_context, make_result):
    # Finding targets must be printable ASCII. Snapshot texts that may hold other
    # characters (a socket protocol, a NetworkManager device name) never become a
    # finding target, so a valid snapshot with them is still analysed.
    sockets = [
        ListeningSocket(protocol="tcpé", state="LISTEN", local_address="0.0.0.0", local_port="22"),
        tcp_socket("0.0.0.0", "80"),
    ]
    devices = [NetworkInterface(device="wlé", interface_type="wifi", state="connected")]

    report = analyze(
        make_context, listening_sockets=sockets_section(make_result, sockets),
        interfaces=make_result("interfaces", S.COMPLETED, devices),
    )

    statuses = {}
    for evaluation in report.evaluations:
        if evaluation.rule_id == "SEC_001":
            statuses[evaluation.target] = evaluation.status
    assert statuses == {"tcpé:0.0.0.0:22": E.INSUFFICIENT_DATA, "tcp:0.0.0.0:80": E.MATCHED}
    assert findings_of(report, "SEC_001")[0].key == FindingKey("SEC_001", "tcp:0.0.0.0:80")
    for finding in report.findings:
        if finding.target is not None:
            for character in finding.target:
                assert 0x21 <= ord(character) <= 0x7E
