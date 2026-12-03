"""Acceptance tests of the whole Phase 15 analysis chain (phase 15.6).

DiagnosticSnapshot -> AnalysisContext -> evidence -> rule engine -> SYS_001 and
NET_004 -> AnalysisReport, always through analyze_snapshot() or
build_analysis_report(). The negative tests check that the current ruleset
draws no diagnosis that its evidence does not support.
"""

import copy

import pytest

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostic_analysis.engine import RuleDefinition
from network_diagnostic.diagnostic_analysis.evidence import snapshot_evidence
from network_diagnostic.diagnostic_analysis.models import (
    DiagnosticFinding, EvaluationStatus, Evidence, RuleEvaluation, RuleResult, Severity,
)
from network_diagnostic.diagnostic_analysis.report_builder import analyze_snapshot, build_analysis_report
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_LIMITATIONS, RULESET_VERSION
from network_diagnostic.diagnostics.dns.models import AddressFamilyResult, DnsAddressResult
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress, LocalIpConfiguration,
    TrafficCounters,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.system.models import SystemInfo, SystemInfoIssue
from network_diagnostic.snapshot.status import CollectionStatus

S = CollectionStatus
E = EvaluationStatus
TOTAL = PacketLossStatus.TOTAL_LOSS
NOT_HEALTHY = "An absence of findings does not mean that the network is healthy or secure."


# --- Builders ------------------------------------------------------------------------


def registered_rule_ids():
    """Rule ids of the production ruleset in execution order (pinned in test_rules_system.py)."""
    rule_ids = []
    for rule in ANALYSIS_RULES:
        rule_ids.append(rule.rule_id)
    return rule_ids


def no_reply(make_ping, target="gateway"):
    return make_ping(target, received=0, loss=100.0, reachable=False, loss_status=TOTAL)


def local_addresses(make_result, *addresses):
    """eth0 with the given (family, "address/prefix") pairs, all global scope."""
    items = []
    for family, text in addresses:
        address, prefix = text.split("/")
        items.append(LocalAddress(family=family, address=address, prefix_length=int(prefix), scope="global"))
    configuration = LocalIpConfiguration(interfaces=[
        InterfaceAddresses(interface_index=2, interface_name="eth0", addresses=items),
    ])
    return make_result("local_addresses", S.COMPLETED, configuration)


def interface_statistics(make_result):
    """eth0 with traffic counters and wlan0 without any (no statistics reported)."""
    report = InterfaceStatisticsReport(interfaces=[
        InterfaceStatistics(
            interface_index=2, interface_name="eth0", operational_state="UP", administrative_up=True, lower_up=True,
            rx=TrafficCounters(bytes=1000, packets=10, errors=0, dropped=0), statistics_source="stats64",
        ),
        InterfaceStatistics(
            interface_index=3, interface_name="wlan0", operational_state="DOWN", administrative_up=True,
            lower_up=False,
        ),
    ])
    return make_result("interface_statistics", S.COMPLETED, report)


def ipv4_only_lookup(make_result, hostname="example.com"):
    """An address lookup whose IPv4 part succeeded and IPv6 part failed (PARTIAL)."""
    value = DnsAddressResult(
        hostname=hostname, execution_status=ExecutionStatus.FAILED, ipv4_addresses=["192.0.2.80"],
        ipv6_addresses=[],
        ipv4=AddressFamilyResult(family=4, execution_status=ExecutionStatus.COMPLETED, addresses=["192.0.2.80"]),
        ipv6=AddressFamilyResult(family=6, execution_status=ExecutionStatus.FAILED, error_code="command_timeout"),
    )
    return make_result("dns.addresses:" + hostname, S.PARTIAL, value, (("command_timeout", "ipv6"),))


def statuses(report):
    found = {}
    for evaluation in report.evaluations:
        found[(evaluation.rule_id, evaluation.target)] = evaluation.status
    return found


def rule_findings(report, rule_id):
    found = []
    for finding in report.findings:
        if finding.rule_id == rule_id:
            found.append(finding)
    return found


def assert_valid_report(report, snapshot):
    """Report invariants of every analysis, whatever the snapshot holds."""
    assert report.snapshot_id == snapshot.snapshot_id
    assert report.ruleset_version == RULESET_VERSION
    assert report.conclusions == ()
    assert NOT_HEALTHY in report.limitations
    for limitation in RULESET_LIMITATIONS:
        assert limitation in report.limitations
    rule_order = []
    for evaluation in report.evaluations:
        if evaluation.rule_id not in rule_order:
            rule_order.append(evaluation.rule_id)
    assert rule_order == registered_rule_ids()
    for finding in report.findings:
        # Every rule family reports its own category of observation.
        prefix = finding.rule_id.split("_")[0]
        categories = {
            "SYS": "collection", "NET": "icmp", "DNS": "dns", "LINK": "link", "SEC": "sockets",
            "IFACE": "interfaces", "IP": "local_ip", "ROUTE": "routing",
        }
        assert finding.category == categories[prefix]
        assert finding.severity is not Severity.CRITICAL


def analyse(context):
    snapshot = context.snapshot
    original = copy.deepcopy(snapshot)
    report = analyze_snapshot(snapshot)
    assert snapshot == original
    assert_valid_report(report, snapshot)
    return report


# --- 14: no unfounded diagnosis ------------------------------------------------------


def test_1_missing_network_manager_is_no_outage(make_context, make_result, make_ping):
    report = analyse(make_context(
        interfaces=make_result("interfaces", S.UNAVAILABLE, issues=(("command_not_found", None),)),
        pings=(make_ping("gateway"),),
    ))

    assert len(report.findings) == 2
    assert report.findings[0].target == "interfaces"
    assert report.findings[0].severity is Severity.INFO
    assert report.findings[1].finding_id == "ROUTE_001.ipv4"
    assert statuses(report)[("NET_004", "ping.gateway")] is E.NOT_MATCHED


def test_2_missing_ipv6_address_is_no_finding(make_context, make_result, make_ping):
    report = analyse(make_context(
        local_addresses=local_addresses(make_result, (4, "192.0.2.10/24")), pings=(make_ping("gateway"),),
    ))

    finding, = report.findings
    assert finding.finding_id == "ROUTE_001.ipv4"
    assert statuses(report)[("SYS_001", "local_addresses")] is E.NOT_MATCHED


def test_3_ipv6_only_system_has_only_an_informational_ipv4_route_observation(make_context, make_result):
    # No IPv4 address or IPv4 default route, so the gateway ping has no target.
    report = analyse(make_context(
        routing=make_result("routing", S.COMPLETED, RoutingSnapshot(hostname="host", routes=[])),
        local_addresses=local_addresses(make_result, (6, "2001:db8::10/64")),
        pings=(make_result("ping.gateway", S.UNAVAILABLE, issues=(("dependency_unavailable", None),)),),
    ))

    finding, = report.findings
    assert finding.finding_id == "ROUTE_002.ipv4"
    assert finding.severity is Severity.INFO
    assert statuses(report)[("NET_004", "ping.gateway")] is E.INSUFFICIENT_DATA
    assert statuses(report)[("SYS_001", "ping.gateway")] is E.INSUFFICIENT_DATA


@pytest.mark.parametrize(("status", "code"), [
    (S.FAILED, "command_execution_failed"),
    (S.FAILED, "parsing_failed"),
    (S.FAILED, "measurement_failed"),
    (S.TIMEOUT, "command_timeout"),
    (S.FAILED, "command_permission_denied"),
])
def test_4_failed_ping_command_is_no_packet_loss_finding(make_context, make_result, status, code):
    report = analyse(make_context(pings=(make_result("ping.gateway", status, issues=((code, None),)),)))

    assert rule_findings(report, "NET_004") == []
    assert statuses(report)[("NET_004", "ping.gateway")] is E.INSUFFICIENT_DATA
    # One collection finding from the rule that owns the code, never a loss finding.
    assert len(report.findings) == 2
    assert report.findings[0].rule_id.startswith("SYS_")
    assert "loss" not in report.findings[0].description.lower()
    assert report.findings[1].finding_id == "ROUTE_001.ipv4"


def test_5_gateway_without_replies_is_no_internet_outage(make_context, make_ping):
    report = analyse(make_context(pings=(no_reply(make_ping), make_ping("internet"), make_ping("google.com"))))

    finding, route = report.findings
    assert route.finding_id == "ROUTE_001.ipv4"
    assert finding.finding_id == "NET_004.gateway"
    text = (finding.title + " " + finding.description).lower()
    assert "internet" not in text
    assert "does not establish a gateway failure or a general network outage" in text


def test_5_gateway_without_replies_is_reported_also_when_internet_fails(make_context, make_ping):
    report = analyse(make_context(pings=(no_reply(make_ping), no_reply(make_ping, "internet"))))

    # Each measurement has its own finding; no combined outage is concluded.
    found = []
    for finding in report.findings:
        found.append(finding.finding_id)
    assert found == ["NET_004.gateway", "NET_005.internet", "ROUTE_001.ipv4"]
    assert report.conclusions == ()


def test_6_missing_dns_response_is_no_tool_failure(make_context, make_result):
    report = analyse(make_context(dns_latency=make_result("dns.latency", S.FAILED, issues=(("dns_no_response", None),))))

    # Phase 16.5: the missing response is a DNS observation (DNS_002), never a tool failure.
    assert len(report.findings) == 2
    assert report.findings[0].finding_id == "DNS_002.latency"
    assert report.findings[1].finding_id == "ROUTE_001.ipv4"
    for rule_id in ("SYS_001", "SYS_002", "SYS_003", "SYS_004"):
        assert statuses(report)[(rule_id, "dns.latency")] is E.NOT_MATCHED


def test_7_usable_partial_result_survives_other_failures(make_context, make_result, make_ping):
    context = make_context(
        dns_addresses=(ipv4_only_lookup(make_result),),
        listening_sockets=make_result("listening_sockets", S.UNAVAILABLE, issues=(("command_not_found", None),)),
        pings=(no_reply(make_ping),),
    )

    report = analyse(context)

    assert Evidence("dns.addresses", "ipv4.address", "192.0.2.80", "example.com") in snapshot_evidence(context)
    found = []
    for finding in report.findings:
        found.append((finding.rule_id, finding.target, finding.severity))
    assert found == [
        ("SYS_001", "dns.addresses:example.com", Severity.WARNING),
        ("SYS_004", "listening_sockets", Severity.ERROR),
        ("SYS_006", "dns.addresses:example.com", Severity.INFO),
        ("NET_004", "ping.gateway", Severity.WARNING),
        ("ROUTE_001", "ipv4", Severity.INFO),
    ]
    assert statuses(report)[("NET_004", "ping.gateway")] is E.MATCHED


def test_8_measurement_that_was_not_requested_is_never_a_passed_check(make_context, make_result):
    not_requested = (("not_requested", None),)
    report = analyse(make_context(
        listening_sockets=make_result("listening_sockets", S.NOT_COLLECTED, issues=not_requested),
        dns_query=make_result("dns.query", S.NOT_COLLECTED, issues=not_requested),
        pings=(make_result("ping.internet", S.NOT_COLLECTED, issues=not_requested),),
    ))

    found = statuses(report)
    for target in ("listening_sockets", "dns.query", "ping.internet"):
        assert found[("SYS_001", target)] is E.NOT_APPLICABLE
    assert found[("NET_004", "ping.gateway")] is E.NOT_APPLICABLE
    finding, = report.findings
    assert finding.finding_id == "ROUTE_001.ipv4"


def test_9_exhausted_time_budget_is_no_network_finding(make_context, make_result):
    skipped = (("time_budget_exhausted", None),)
    report = analyse(make_context(
        time_budget_seconds=10.0, time_budget_exhausted=True,
        dns_query=make_result("dns.query", S.NOT_COLLECTED, issues=skipped),
        dns_latency=make_result("dns.latency", S.NOT_COLLECTED, issues=skipped),
        pings=(
            make_result("ping.gateway", S.NOT_COLLECTED, issues=skipped),
            make_result("ping.internet", S.TIMEOUT, issues=(("time_budget_interrupted", None),)),
        ),
    ))

    # The captured route remains available alongside the snapshot-level collection finding.
    assert len(report.findings) == 2
    assert report.findings[0].finding_id == "SYS_005.snapshot"
    assert "does not show a slow or unavailable network" in report.findings[0].description
    assert report.findings[1].finding_id == "ROUTE_001.ipv4"
    found = statuses(report)
    for target in ("dns.query", "dns.latency", "ping.gateway", "ping.internet"):
        assert found[("SYS_001", target)] is E.INSUFFICIENT_DATA
    assert found[("NET_004", "ping.gateway")] is E.INSUFFICIENT_DATA


def test_10_empty_findings_do_not_claim_a_healthy_network(make_context, make_ping, make_result):
    routing = make_result("routing", S.NOT_COLLECTED, issues=(("not_requested", None),))
    report = analyse(make_context(routing=routing, pings=(make_ping("gateway"),)))

    assert report.findings == ()
    # The report has no health score, certainty percentage or overall status field.
    fields = list(report.__dataclass_fields__)
    assert fields == [
        "snapshot_id", "ruleset_version", "findings", "evaluations", "conclusions", "limitations",
        "correlation_evaluations",
    ]
    assert report.conclusions == ()


def test_11_every_collection_failed_without_an_overall_diagnosis(make_context, make_result):
    failed = (("command_execution_failed", None),)
    report = analyse(make_context(
        routing=make_result("routing", S.FAILED, issues=(("command_execution_failed", "routes"),
                                                         ("dependency_unavailable", "interface"),
                                                         ("dependency_unavailable", "ip_address"),
                                                         ("dependency_unavailable", "gateway"))),
        interfaces=make_result("interfaces", S.FAILED, issues=failed),
        listening_sockets=make_result("listening_sockets", S.FAILED, issues=failed),
        pings=(make_result("ping.gateway", S.FAILED, issues=failed),),
        dns_query=make_result("dns.query", S.FAILED, issues=failed),
        dns_latency=make_result("dns.latency", S.UNAVAILABLE, issues=(("command_not_found", None),)),
    ))

    assert rule_findings(report, "NET_004") == []
    assert len(rule_findings(report, "SYS_001")) == 5
    assert len(rule_findings(report, "SYS_004")) == 1
    assert statuses(report)[("NET_004", "ping.gateway")] is E.INSUFFICIENT_DATA
    assert (
        "Diagnostic operations without usable data: 6. Their observations could not be analysed, "
        "and missing data is not evidence of a network fault."
    ) in report.limitations


# --- 7 and 14.12: invented evidence is rejected --------------------------------------


def rich_context(make_context, make_result, make_ping):
    return make_context(
        local_addresses=local_addresses(make_result, (4, "192.0.2.10/24"), (6, "2001:db8::10/64")),
        interface_statistics=interface_statistics(make_result),
        pings=(no_reply(make_ping), make_ping("internet")),
    )


GENUINE = (
    Evidence("local_addresses", "ipv4.global_address", "192.0.2.10/24", "eth0"),
    Evidence("interface_statistics", "rx.errors", 0, "eth0", "packets"),
    Evidence("ping.gateway", "min_rtt_ms", None, "gateway", "ms"),
    Evidence("ping.internet", "packet_loss_percent", 0.0, "internet", "%"),
)
FORGED = {
    # A real IPv4 address presented as an IPv6 observation.
    "ipv4_as_ipv6": Evidence("local_addresses", "ipv6.global_address", "192.0.2.10/24", "eth0"),
    # A real address attributed to another interface.
    "wrong_interface": Evidence("local_addresses", "ipv4.global_address", "192.0.2.10/24", "wlan0"),
    # A counter that wlan0 did not report, presented as zero.
    "missing_counter_as_zero": Evidence("interface_statistics", "rx.errors", 0, "wlan0", "packets"),
    # A missing round-trip time presented as zero.
    "missing_value_as_zero": Evidence("ping.gateway", "min_rtt_ms", 0.0, "gateway", "ms"),
    # A real value of ping.internet attributed to the gateway ping.
    "value_of_another_operation": Evidence("ping.gateway", "packet_loss_percent", 0.0, "gateway", "%"),
    # An issue code that the completed routing result does not have.
    "invented_issue_code": Evidence("routing", "issue_code", "command_not_found"),
    # The right counter with the wrong unit.
    "wrong_unit": Evidence("interface_statistics", "rx.bytes", 1000, "eth0", "packets"),
    # A count presented as a different type.
    "count_as_text": Evidence("local_addresses", "ipv6.address_count", "1", "eth0"),
    "fabricated_route_metric": Evidence("routing", "metric", 0, "ipv4.default.1"),
    "fabricated_interface_absence": Evidence("local_addresses", "interface_present", False, "eth0"),
}


def citing_rule(evidence):
    def evaluate(context):
        finding = DiagnosticFinding(
            finding_id="TST_001.a", rule_id="TST_001", category="test", severity=Severity.INFO, title="Test",
            description="Test finding.", evidence=(evidence,),
        )
        return RuleResult(evaluations=(RuleEvaluation("TST_001", E.MATCHED),), findings=(finding,))
    return RuleDefinition("TST_001", evaluate)


def build_with(context, evidence):
    rules = ANALYSIS_RULES + (citing_rule(evidence),)
    return build_analysis_report(context, rules, RULESET_VERSION, RULESET_LIMITATIONS)


@pytest.mark.parametrize("evidence", GENUINE)
def test_genuine_evidence_is_accepted(make_context, make_result, make_ping, evidence):
    report = build_with(rich_context(make_context, make_result, make_ping), evidence)

    assert report.findings[-1].evidence == (evidence,)


@pytest.mark.parametrize("name", list(FORGED))
def test_forged_evidence_is_rejected(make_context, make_result, make_ping, name):
    with pytest.raises(ValueError) as caught:
        build_with(rich_context(make_context, make_result, make_ping), FORGED[name])

    assert str(caught.value) == "rule TST_001 returned evidence that is not from the snapshot"


# --- 9: snapshot immutability --------------------------------------------------------


def test_nested_snapshot_data_is_unchanged_and_later_changes_do_not_reach_the_report(
    make_context, make_result, make_ping,
):
    context = rich_context(make_context, make_result, make_ping)
    snapshot = context.snapshot
    original = copy.deepcopy(snapshot)

    report = analyze_snapshot(snapshot)

    assert snapshot == original
    before = copy.deepcopy(report)
    snapshot.pings[0].value.packets_received = 4
    snapshot.local_addresses.value.interfaces[0].addresses.clear()
    snapshot.interface_statistics.value.interfaces[0].rx.errors = 7
    snapshot.routing.value.routes.append("10.0.0.0/8 dev eth1")
    assert report == before
    assert report.findings[0].evidence[2] == Evidence("ping.gateway", "packets_received", 0, "gateway", "packets")


# --- 16: distribution independence ---------------------------------------------------

DISTRIBUTIONS = (
    ("Debian GNU/Linux", "debian", "12", None),
    ("Debian GNU/Linux", "debian", "13", None),
    ("Ubuntu", "ubuntu", "24.04", ("debian",)),
    ("Ubuntu", "ubuntu", "26.04", ("debian",)),
    ("Linux Mint", "linuxmint", "22.3", ("ubuntu", "debian")),
    ("Red Hat Enterprise Linux", "rhel", "9.6", ("fedora",)),
    ("Red Hat Enterprise Linux", "rhel", "10.0", ("centos", "fedora")),
    ("Rocky Linux", "rocky", "9.6", ("rhel", "centos", "fedora")),
    ("Rocky Linux", "rocky", "10.0", ("rhel", "centos", "fedora")),
    ("AlmaLinux", "almalinux", "9.6", ("rhel", "centos", "fedora")),
    ("AlmaLinux", "almalinux", "10.0", ("rhel", "centos", "fedora")),
)


def system_info(name, distribution_id, version, like):
    return SystemInfo(
        operating_system="Linux", distribution_name=name, distribution_id=distribution_id,
        distribution_version_id=version, distribution_id_like=like, kernel_release="6.1.0", architecture="x86_64",
    )


def network_results(report):
    """The report without the system_info evaluation and findings, which describe the distribution data."""
    evaluations = []
    for evaluation in report.evaluations:
        if evaluation.target != "system_info":
            evaluations.append(evaluation)
    findings = []
    for finding in report.findings:
        if finding.target != "system_info":
            findings.append(finding)
    return (tuple(findings), tuple(evaluations), report.limitations)


def test_every_distribution_gives_the_same_network_results(make_context, make_result, make_ping):
    def build(info):
        return make_context(
            system_info=info,
            interfaces=make_result("interfaces", S.UNAVAILABLE, issues=(("command_not_found", None),)),
            local_addresses=local_addresses(make_result, (4, "192.0.2.10/24")),
            pings=(no_reply(make_ping), make_ping("internet")),
        )

    expected = network_results(analyse(build(None)))
    for name, distribution_id, version, like in DISTRIBUTIONS:
        report = analyse(build(system_info(name, distribution_id, version, like)))
        assert network_results(report) == expected, distribution_id
        assert statuses(report)[("SYS_001", "system_info")] is E.NOT_MATCHED


def test_missing_os_release_changes_only_the_system_info_result(make_context, make_ping):
    info = SystemInfo(
        operating_system="Linux", kernel_release="6.1.0", architecture="x86_64",
        issues=(SystemInfoIssue(field="os_release", code="source_missing"),),
    )

    with_issue = analyse(make_context(system_info=info, pings=(no_reply(make_ping),)))
    without = analyse(make_context(pings=(no_reply(make_ping),)))

    assert network_results(with_issue) == network_results(without)
    assert rule_findings(with_issue, "SYS_001")[0].severity is Severity.INFO
