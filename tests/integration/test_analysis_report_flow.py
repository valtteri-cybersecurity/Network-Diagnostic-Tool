"""Phase 15.5: snapshot collection -> diagnostic_service.analyze_snapshot -> AnalysisReport.

Snapshots are collected by the real snapshot collector; only the command runner
seam of each diagnostic module is replaced, so no command runs. The analysis
goes through the public service entry point only.
"""

import copy
from pathlib import Path
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandExecutionError, CommandNotFoundError, CommandPermissionError, CommandTimeoutError, CommandUntrustedError,
)
from network_diagnostic.diagnostic_analysis.models import AnalysisReport, EvaluationStatus, Evidence, Severity
from network_diagnostic.diagnostic_analysis.report_builder import GENERAL_LIMITATIONS
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES, RULESET_LIMITATIONS, RULESET_VERSION
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.icmp import collector as icmp_collector
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.routing import collector as routing_collector
from network_diagnostic.diagnostics.sockets import collector as sockets_collector
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.infrastructure.command_runner import CommandResult
from network_diagnostic.snapshot import collector as snapshot_collector

FIXTURES = Path(__file__).parents[1] / "fixtures"
E = EvaluationStatus
GATEWAY = "192.0.2.1"
INTERNET = "8.8.8.8"
ROUTES = "default via 192.0.2.1 dev eth0 proto dhcp metric 100\n192.0.2.0/24 dev eth0 proto kernel scope link\n"
SCOPE_LIMITATIONS = GENERAL_LIMITATIONS + RULESET_LIMITATIONS
NOTHING_ELSE = {
    "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
}
# Phrases of an overall diagnosis that the initial rules must never state.
DIAGNOSIS_PHRASES = ("healthy", "is secure", "is faulty", "is broken", "has failed", "root cause is", "outage was")


def registered_rule_ids():
    """Rule ids of the production ruleset in execution order (pinned in test_rules_system.py)."""
    rule_ids = []
    for rule in ANALYSIS_RULES:
        rule_ids.append(rule.rule_id)
    return rule_ids


def ping_output(name):
    return FIXTURES.joinpath("ping", name).read_text(encoding="utf-8")


def install_commands(monkeypatch, gateway="success.txt", internet="success.txt", routes=ROUTES):
    """Replace the ping and route commands; an outcome is a fixture name or an exception."""
    outcomes = {GATEWAY: gateway, INTERNET: internet}

    def run_ping(arguments, **options):
        outcome = outcomes[arguments[-1]]
        if isinstance(outcome, BaseException):
            raise outcome
        code = 0
        if outcome == "total_loss.txt":
            code = 1
        return CommandResult(list(arguments), ping_output(outcome), "", code, 0.0)

    def run_route(arguments, **options):
        if isinstance(routes, BaseException):
            raise routes
        return CommandResult(list(arguments), routes, "", 0, 0.0)

    monkeypatch.setattr(icmp_collector, "run_command", run_ping)
    monkeypatch.setattr(routing_collector, "run_command", run_route)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))


def collect(**options):
    request = dict(NOTHING_ELSE)
    request["ping_targets"] = ("gateway",)
    request.update(options)
    return diagnostic_service.collect_diagnostic_snapshot(**request)


def analyse(snapshot):
    original = copy.deepcopy(snapshot)
    report = diagnostic_service.analyze_snapshot(snapshot)
    assert type(report) is AnalysisReport
    assert report.snapshot_id == snapshot.snapshot_id
    assert report.ruleset_version == RULESET_VERSION
    assert report.conclusions == ()
    assert report.limitations[:len(SCOPE_LIMITATIONS)] == SCOPE_LIMITATIONS
    assert snapshot == original
    assert_no_overall_diagnosis(report)
    return report


def assert_no_overall_diagnosis(report):
    for finding in report.findings:
        text = (finding.title + " " + finding.description).lower()
        for phrase in DIAGNOSIS_PHRASES:
            assert phrase not in text, text


def evaluation(report, rule_id, target):
    for item in report.evaluations:
        if item.rule_id == rule_id and item.target == target:
            return item
    raise AssertionError((rule_id, target))


def findings(report, rule_id):
    found = []
    for item in report.findings:
        if item.rule_id == rule_id:
            found.append(item)
    return found


def snapshot_limitations(report):
    return report.limitations[len(SCOPE_LIMITATIONS):]


# --- Scenarios -----------------------------------------------------------------------


def test_gateway_that_answers(monkeypatch):
    install_commands(monkeypatch)

    report = analyse(collect())

    assert report.findings == ()
    assert evaluation(report, "NET_004", "ping.gateway").status is E.NOT_MATCHED
    assert evaluation(report, "SYS_001", "ping.gateway").status is E.NOT_MATCHED
    assert evaluation(report, "SYS_001", "system_info").status is E.NOT_APPLICABLE
    rule_order = []
    for item in report.evaluations:
        if item.rule_id not in rule_order:
            rule_order.append(item.rule_id)
    assert rule_order == registered_rule_ids()


def test_gateway_measurement_without_replies(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt")

    report = analyse(collect())

    assert findings(report, "SYS_001") == []
    finding = findings(report, "NET_004")[0]
    assert finding.severity is Severity.WARNING
    assert finding.evidence == (
        Evidence("ping.gateway", "collection_status", "completed", "gateway"),
        Evidence("ping.gateway", "packets_sent", 3, "gateway", "packets"),
        Evidence("ping.gateway", "packets_received", 0, "gateway", "packets"),
        Evidence("ping.gateway", "packet_loss_percent", 100.0, "gateway", "%"),
        Evidence("ping.gateway", "address_family", 4, "gateway"),
        Evidence("ping.gateway", "icmp_errors", 3, "gateway"),
    )
    assert "does not establish a gateway failure" in finding.description


def test_missing_ping_command(monkeypatch):
    install_commands(monkeypatch, gateway=CommandNotFoundError("ping was not found"))

    report = analyse(collect())

    assert len(report.findings) == 1
    sys_findings = findings(report, "SYS_004")
    assert sys_findings[0].title == "Diagnostic command not found"
    assert sys_findings[0].target == "ping.gateway"
    assert evaluation(report, "NET_004", "ping.gateway").status is E.INSUFFICIENT_DATA
    assert findings(report, "NET_004") == []
    assert snapshot_limitations(report) == (
        "Diagnostic operations without usable data: 1. Their observations could not be analysed, "
        "and missing data is not evidence of a network fault.",
        "Diagnostic operations not requested: 8. They were not measured or analysed.",
        # NET_004, NET_006 and NET_009 cannot evaluate the gateway ping that did not run.
        "Rule evaluations without the data they need: 3. Each states its reason and is not a negative result.",
    )


@pytest.mark.parametrize(("error", "finding_id", "reason"), [
    (CommandUntrustedError("ping is not trusted"), "SYS_002.7.command_untrusted",
     "The ping command was not available, so no gateway measurement exists."),
    (CommandPermissionError("ping is not permitted"), "SYS_003.7.command_permission_denied",
     "Permission to run ping was denied, so no gateway measurement exists."),
    (CommandTimeoutError("ping timed out"), "SYS_001.7.command_timeout",
     "The gateway ping was stopped by a timeout before it completed."),
])
def test_technical_gateway_ping_failure_goes_to_its_collection_rule(monkeypatch, error, finding_id, reason):
    install_commands(monkeypatch, gateway=error)

    report = analyse(collect())

    ids = []
    for finding in report.findings:
        ids.append(finding.finding_id)
    assert ids == [finding_id]
    net = evaluation(report, "NET_004", "ping.gateway")
    assert net.status is E.INSUFFICIENT_DATA
    assert net.reason == reason


def test_untrusted_and_denied_commands_next_to_a_usable_gateway_measurement(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt", internet=CommandUntrustedError("ping is not trusted"))
    monkeypatch.setattr(dns_collector, "run_command", Mock(side_effect=CommandPermissionError("getent denied")))

    report = analyse(collect(ping_targets=("gateway", "internet"), include_dns_query=True))

    ids = []
    for finding in report.findings:
        ids.append(finding.finding_id)
    # total_loss.txt reports "+3 errors": NET_009 is a separate, real observation.
    assert ids == [
        "SYS_002.8.command_untrusted", "SYS_003.9.command_permission_denied", "NET_004.gateway", "NET_009.gateway",
    ]


def test_gateway_ping_not_requested(monkeypatch):
    install_commands(monkeypatch)

    report = analyse(collect(ping_targets=()))

    net = evaluation(report, "NET_004", "ping.gateway")
    assert net.status is E.NOT_APPLICABLE
    assert net.reason == "The gateway ping was not requested."
    assert report.findings == ()


def test_technical_failures_next_to_usable_partial_results(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt", internet="success.txt")
    monkeypatch.setattr(dns_collector, "run_command", Mock(side_effect=CommandExecutionError("getent failed")))
    monkeypatch.setattr(sockets_collector, "run_command", Mock(side_effect=CommandNotFoundError("no ss")))

    report = analyse(collect(
        ping_targets=("gateway", "internet"), include_dns_query=True, include_listening_sockets=True,
    ))

    targets = []
    for finding in report.findings:
        targets.append((finding.rule_id, finding.target))
    assert targets == [
        ("SYS_001", "dns.query"), ("SYS_004", "listening_sockets"), ("NET_004", "ping.gateway"),
        ("NET_009", "ping.gateway"),
    ]
    assert evaluation(report, "SYS_001", "ping.internet").status is E.NOT_MATCHED
    assert evaluation(report, "NET_004", "ping.gateway").status is E.MATCHED
    assert len(findings(report, "NET_004")) == 1


def test_every_requested_collection_failed(monkeypatch):
    install_commands(
        monkeypatch, internet=CommandNotFoundError("ping was not found"),
        routes=CommandExecutionError("ip route failed"),
    )
    monkeypatch.setattr(dns_collector, "run_command", Mock(side_effect=CommandExecutionError("getent failed")))
    monkeypatch.setattr(interfaces_collector, "run_command", Mock(side_effect=CommandExecutionError("nmcli failed")))

    report = analyse(collect(
        ping_targets=("gateway", "internet"), include_routing=True, include_interfaces=True, include_dns_query=True,
    ))

    targets = []
    for finding in report.findings:
        targets.append((finding.rule_id, finding.target))
    # The gateway ping fails with the route read that it needs.
    assert targets == [
        ("SYS_001", "routing"), ("SYS_001", "interfaces"), ("SYS_001", "ping.gateway"), ("SYS_001", "dns.query"),
        ("SYS_004", "ping.internet"),
    ]
    net = evaluation(report, "NET_004", "ping.gateway")
    assert net.status is E.INSUFFICIENT_DATA
    assert net.reason == "The gateway ping did not produce a usable measurement."
    assert findings(report, "NET_004") == []
    assert snapshot_limitations(report)[0] == (
        "Diagnostic operations without usable data: 5. Their observations could not be analysed, "
        "and missing data is not evidence of a network fault."
    )
    assert "An absence of findings does not mean that the network is healthy or secure." in report.limitations


def test_same_snapshot_analysed_several_times(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt")
    monkeypatch.setattr(dns_collector, "run_command", Mock(side_effect=CommandExecutionError("getent failed")))
    snapshot = collect(include_dns_query=True)

    first = analyse(snapshot)
    second = analyse(snapshot)
    third = analyse(copy.deepcopy(snapshot))

    assert first == second == third
    assert first.findings == third.findings
    assert first.evaluations == third.evaluations
    assert first.limitations == third.limitations


def test_invalid_snapshot_is_rejected(monkeypatch):
    install_commands(monkeypatch)
    snapshot = collect()
    snapshot.pings = list(snapshot.pings)

    with pytest.raises(ValueError):
        diagnostic_service.analyze_snapshot(snapshot)
    with pytest.raises(ValueError) as caught:
        diagnostic_service.analyze_snapshot(object())
    assert str(caught.value) == "snapshot must be a DiagnosticSnapshot"


def test_report_does_not_change_when_the_snapshot_changes_later(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt")
    snapshot = collect()
    report = analyse(snapshot)
    before = copy.deepcopy(report)

    ping = snapshot.pings[0].value
    ping.packets_sent = 10
    ping.packets_received = 10
    ping.packet_loss_percent = 0.0

    assert report == before
    assert report.findings[0].evidence[1].value == 3
    assert report.findings[0].evidence[3].value == 100.0
    # The changed snapshot itself now gives a different report.
    changed = diagnostic_service.analyze_snapshot(snapshot)
    for finding in changed.findings:
        assert finding.rule_id != "NET_004"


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


def setup_gateway_without_replies(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt")
    return {}


def setup_missing_network_manager(monkeypatch):
    install_commands(monkeypatch)
    monkeypatch.setattr(interfaces_collector, "run_command", Mock(side_effect=CommandNotFoundError("no nmcli")))
    return {"include_interfaces": True}


def setup_missing_ping(monkeypatch):
    install_commands(monkeypatch, gateway=CommandNotFoundError("ping was not found"))
    return {}


def setup_missing_resolver_tools(monkeypatch):
    install_commands(monkeypatch)
    monkeypatch.setattr(dns_collector, "run_command", Mock(side_effect=CommandNotFoundError("no resolver tool")))
    return {"include_dns_query": True}


def without_system_info(report):
    """The report without the system_info evaluation, which reflects the distribution data."""
    evaluations = []
    for item in report.evaluations:
        if item.target != "system_info":
            evaluations.append(item)
    return (report.findings, tuple(evaluations), report.limitations)


@pytest.mark.parametrize("setup", [
    setup_gateway_without_replies, setup_missing_network_manager, setup_missing_ping, setup_missing_resolver_tools,
])
def test_report_does_not_depend_on_the_distribution(monkeypatch, setup):
    reports = []
    for info in (DEBIAN, RHEL):
        options = setup(monkeypatch)
        monkeypatch.setattr(snapshot_collector, "collect_system_info", Mock(return_value=info))
        reports.append(analyse(collect(include_system_info=True, **options)))

    debian, rhel = reports
    assert without_system_info(debian) == without_system_info(rhel)
    assert evaluation(debian, "SYS_001", "system_info").status is E.NOT_MATCHED
    assert evaluation(rhel, "SYS_001", "system_info").status is E.NOT_MATCHED
    for finding in debian.findings:
        for item in finding.evidence:
            assert item.operation_id != "system_info"


def test_missing_network_manager_is_an_informational_finding(monkeypatch):
    options = setup_missing_network_manager(monkeypatch)

    report = analyse(collect(**options))

    assert len(report.findings) == 1
    assert report.findings[0].target == "interfaces"
    assert report.findings[0].severity is Severity.INFO
    assert evaluation(report, "NET_004", "ping.gateway").status is E.NOT_MATCHED
