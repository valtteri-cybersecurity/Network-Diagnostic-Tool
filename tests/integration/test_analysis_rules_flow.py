"""Integration from snapshot collection to validated analysis.

Snapshots are collected by the real snapshot collector; only the command runner
seam of each diagnostic module is replaced, so no command runs. The production
rules SYS_001 and NET_004 run through execute_rules, which checks every finding
against its evaluation and against the snapshot's evidence.
"""

import copy
from pathlib import Path
from unittest.mock import Mock

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import CommandExecutionError, CommandNotFoundError
from network_diagnostic.diagnostic_analysis.context import build_analysis_context
from network_diagnostic.diagnostic_analysis.engine import execute_rules
from network_diagnostic.diagnostic_analysis.models import EvaluationStatus, Evidence, Severity
from network_diagnostic.diagnostic_analysis.rules import ANALYSIS_RULES
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.icmp import collector as icmp_collector
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.routing import collector as routing_collector
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.infrastructure.command_runner import CommandResult
from network_diagnostic.snapshot import collector as snapshot_collector

FIXTURES = Path(__file__).parents[1] / "fixtures"
E = EvaluationStatus
GATEWAY = "192.0.2.1"
INTERNET = "8.8.8.8"
ROUTES = "default via 192.0.2.1 dev eth0 proto dhcp metric 100\n192.0.2.0/24 dev eth0 proto kernel scope link\n"
NOTHING_ELSE = {
    "address_hostnames": (), "include_routing": False, "include_interfaces": False,
    "include_listening_sockets": False, "include_dns_query": False, "include_dns_latency": False,
}


def registered_rule_ids():
    """Rule ids of the production ruleset in execution order (pinned in test_rules_system.py)."""
    rule_ids = []
    for rule in ANALYSIS_RULES:
        rule_ids.append(rule.rule_id)
    return rule_ids


def ping_output(name):
    return FIXTURES.joinpath("ping", name).read_text(encoding="utf-8")


def install_commands(monkeypatch, gateway="success.txt", internet="success.txt"):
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
        return CommandResult(list(arguments), ROUTES, "", 0, 0.0)

    monkeypatch.setattr(icmp_collector, "run_command", run_ping)
    monkeypatch.setattr(routing_collector, "run_command", run_route)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))


def analyse(monkeypatch, **options):
    request = dict(NOTHING_ELSE)
    request["ping_targets"] = ("gateway",)
    request.update(options)
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request)
    context = build_analysis_context(snapshot)
    original = copy.deepcopy(snapshot)
    execution = execute_rules(context, ANALYSIS_RULES)
    assert snapshot == original
    return execution


def evaluation(execution, rule_id, target):
    for item in execution.evaluations:
        if item.rule_id == rule_id and item.target == target:
            return item
    raise AssertionError((rule_id, target))


def findings(execution, rule_id):
    found = []
    for item in execution.findings:
        if item.rule_id == rule_id:
            found.append(item)
    return found


def test_rules_run_in_their_registered_order(monkeypatch):
    install_commands(monkeypatch)

    execution = analyse(monkeypatch)

    assert execution.rule_ids == tuple(registered_rule_ids())
    rule_order = []
    for item in execution.evaluations:
        if item.rule_id not in rule_order:
            rule_order.append(item.rule_id)
    assert rule_order == registered_rule_ids()


def test_gateway_that_answers(monkeypatch):
    install_commands(monkeypatch)

    execution = analyse(monkeypatch)

    assert evaluation(execution, "NET_004", "ping.gateway").status is E.NOT_MATCHED
    assert evaluation(execution, "SYS_001", "ping.gateway").status is E.NOT_MATCHED
    assert execution.findings == ()


def test_gateway_measurement_without_replies(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt")

    execution = analyse(monkeypatch)

    assert evaluation(execution, "NET_004", "ping.gateway").status is E.MATCHED
    assert evaluation(execution, "SYS_001", "ping.gateway").status is E.NOT_MATCHED
    assert findings(execution, "SYS_001") == []
    finding = findings(execution, "NET_004")[0]
    assert finding.severity is Severity.WARNING
    assert finding.evidence == (
        Evidence("ping.gateway", "collection_status", "completed", "gateway"),
        Evidence("ping.gateway", "packets_sent", 3, "gateway", "packets"),
        Evidence("ping.gateway", "packets_received", 0, "gateway", "packets"),
        Evidence("ping.gateway", "packet_loss_percent", 100.0, "gateway", "%"),
        Evidence("ping.gateway", "address_family", 4, "gateway"),
        Evidence("ping.gateway", "icmp_errors", 3, "gateway"),
    )


def test_missing_ping_command(monkeypatch):
    install_commands(monkeypatch, gateway=CommandNotFoundError("ping was not found"))

    execution = analyse(monkeypatch)

    # Phase 16.1: a missing command is reported by SYS_004, not by SYS_001.
    assert findings(execution, "SYS_001") == []
    sys_findings = findings(execution, "SYS_004")
    assert len(sys_findings) == 1
    assert sys_findings[0].title == "Diagnostic command not found"
    assert sys_findings[0].severity is Severity.ERROR
    assert sys_findings[0].evidence == (
        Evidence("ping.gateway", "collection_status", "unavailable", "gateway"),
        Evidence("ping.gateway", "issue_code", "command_not_found", "gateway"),
    )
    net = evaluation(execution, "NET_004", "ping.gateway")
    assert net.status is E.INSUFFICIENT_DATA
    assert net.reason == "The ping command was not available, so no gateway measurement exists."
    assert findings(execution, "NET_004") == []


def test_gateway_ping_not_requested(monkeypatch):
    install_commands(monkeypatch)

    execution = analyse(monkeypatch, ping_targets=())

    assert evaluation(execution, "NET_004", "ping.gateway").status is E.NOT_APPLICABLE
    assert execution.findings == ()


def test_dns_collection_failure_does_not_stop_gateway_analysis(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt")
    monkeypatch.setattr(dns_collector, "run_command", Mock(side_effect=CommandExecutionError("getent failed")))

    execution = analyse(monkeypatch, include_dns_query=True)

    sys_findings = findings(execution, "SYS_001")
    assert len(sys_findings) == 1
    assert sys_findings[0].target == "dns.query"
    assert sys_findings[0].title == "Diagnostic command failed"
    assert evaluation(execution, "NET_004", "ping.gateway").status is E.MATCHED


def test_gateway_without_replies_next_to_an_answering_internet_target(monkeypatch):
    install_commands(monkeypatch, gateway="total_loss.txt", internet="success.txt")

    execution = analyse(monkeypatch, ping_targets=("gateway", "internet"))

    net_findings = findings(execution, "NET_004")
    assert len(net_findings) == 1
    assert "internet" not in net_findings[0].title.lower()
    assert "internet" not in net_findings[0].description.lower()
    for item in net_findings[0].evidence:
        assert item.operation_id == "ping.gateway"
    assert evaluation(execution, "SYS_001", "ping.internet").status is E.NOT_MATCHED
    # No correlation yet: the engine returns only the two rules' evaluations.
    assert execution.rule_ids == tuple(registered_rule_ids())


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


def network_results(execution):
    """Evaluations and findings without the system_info background."""
    found = []
    for item in execution.evaluations:
        if item.target != "system_info":
            found.append((item.rule_id, item.target, item.status, item.reason))
    for item in execution.findings:
        found.append((item.finding_id, item.target, item.severity, item.title, item.description, item.evidence))
    return found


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


@pytest.mark.parametrize("setup", [
    setup_gateway_without_replies, setup_missing_network_manager, setup_missing_ping,
])
def test_results_do_not_depend_on_the_distribution(monkeypatch, setup):
    executions = []
    for info in (DEBIAN, RHEL):
        options = setup(monkeypatch)
        monkeypatch.setattr(snapshot_collector, "collect_system_info", Mock(return_value=info))
        executions.append(analyse(monkeypatch, include_system_info=True, **options))

    debian, rhel = executions
    assert network_results(debian) == network_results(rhel)
    assert evaluation(debian, "SYS_001", "system_info").status is E.NOT_MATCHED
    assert evaluation(rhel, "SYS_001", "system_info").status is E.NOT_MATCHED


def test_missing_network_manager_is_an_informational_collection_finding(monkeypatch):
    options = setup_missing_network_manager(monkeypatch)

    execution = analyse(monkeypatch, **options)

    sys_findings = findings(execution, "SYS_004")
    assert len(execution.findings) == 1
    assert sys_findings[0].target == "interfaces"
    assert sys_findings[0].severity is Severity.INFO
    assert evaluation(execution, "NET_004", "ping.gateway").status is E.NOT_MATCHED


IP_ADDRESS_COMMAND = ("ip", "-j", "address", "show")
IP_LINK_COMMAND = ("ip", "-j", "-s", "link", "show")


def collect_interface_sections(monkeypatch, address_command_failed=False, ping_targets=()):
    """Run the real collector and parser with simulated iproute2 observations."""
    outputs = {
        IP_ADDRESS_COMMAND: "interface_analysis_addresses.json",
        IP_LINK_COMMAND: "interface_analysis_links.json",
    }

    def run_ip(arguments, **options):
        command = tuple(arguments)
        if command == IP_ADDRESS_COMMAND and address_command_failed:
            raise CommandExecutionError("example raw command failure")
        output = FIXTURES.joinpath("network", outputs[command]).read_text(encoding="utf-8")
        return CommandResult(list(arguments), output, "", 0, 0.0)

    runner = Mock(side_effect=run_ip)
    monkeypatch.setattr(interfaces_collector, "run_command", runner)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    snapshot = diagnostic_service.collect_diagnostic_snapshot(
        **NOTHING_ELSE, ping_targets=ping_targets, include_local_addresses=True, include_interface_statistics=True,
    )
    assert runner.call_count == 2
    runner.reset_mock()
    runner.side_effect = AssertionError("Analysis cannot collect additional observations")
    return snapshot, runner


def test_interface_sections_flow_through_public_analysis(monkeypatch):
    snapshot, runner = collect_interface_sections(monkeypatch)
    original = copy.deepcopy(snapshot)

    report = diagnostic_service.analyze_snapshot(snapshot)

    assert report == diagnostic_service.analyze_snapshot(copy.deepcopy(snapshot))
    assert snapshot == original
    runner.assert_not_called()
    assert report.ruleset_version == "0.9.0"
    assert report.conclusions == ()
    actual = []
    for finding in report.findings:
        actual.append(finding.finding_id)
        assert finding.severity is Severity.INFO
        assert finding.title.isascii()
        assert finding.description.isascii()
    assert actual == ["IFACE_001.7", "IP_001.7", "IP_002.7", "IP_002.4", "IP_003.7"]
    assert len(set(actual)) == len(actual)
    assert evaluation(report, "IFACE_001", "br0").status is E.NOT_MATCHED
    assert evaluation(report, "IFACE_003", "lo").status is E.NOT_MATCHED
    assert "loopback address was reported" in evaluation(report, "IP_002", "lo").reason
    assert "no IPv4 addresses" in evaluation(report, "IP_001", "veth1").reason
    assert evaluation(report, "NET_001", None).status is E.NOT_APPLICABLE
    assert findings(report, "IP_003")[0].evidence == (
        Evidence("local_addresses", "ipv6.link_address", "fe80::2/64", "veth0"),
        Evidence("local_addresses", "ipv6.address_flag.tentative", "fe80::2/64", "veth0"),
    )


def test_failed_address_collection_does_not_replace_link_evidence_or_duplicate_sys(monkeypatch):
    snapshot, runner = collect_interface_sections(monkeypatch, address_command_failed=True)

    report = diagnostic_service.analyze_snapshot(snapshot)

    runner.assert_not_called()
    assert evaluation(report, "IFACE_001", "veth0").status is E.MATCHED
    for rule_id in ("IP_001", "IP_002", "IP_003", "IP_004"):
        assert evaluation(report, rule_id, "local_addresses").status is E.INSUFFICIENT_DATA
        assert not findings(report, rule_id)
    failure, = findings(report, "SYS_001")
    assert failure.target == "local_addresses"
    assert "example raw command failure" not in repr(report)


@pytest.mark.parametrize("route_command_failed", [False, True])
def test_routing_collection_flows_through_public_analysis(monkeypatch, route_command_failed):
    rows = (
        "default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100\n"
        "default dev ppp0 proto static scope link metric 200\n"
        "blackhole default metric 250\n"
    )

    def run_route(arguments, **options):
        if arguments == ["hostname"]:
            return CommandResult(arguments, "private-host\n", "", 0, 0.0)
        assert arguments == ["ip", "-4", "route"]
        if route_command_failed:
            raise CommandExecutionError("example raw routing failure")
        return CommandResult(arguments, rows, "", 0, 0.0)

    runner = Mock(side_effect=run_route)
    monkeypatch.setattr(routing_collector, "run_command", runner)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    request = dict(NOTHING_ELSE)
    request["include_routing"] = True
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request, ping_targets=())
    assert runner.call_count == 2
    original = copy.deepcopy(snapshot)
    runner.reset_mock()
    runner.side_effect = AssertionError("Analysis cannot collect additional observations")

    report = diagnostic_service.analyze_snapshot(snapshot)

    runner.assert_not_called()
    assert snapshot == original
    assert report == diagnostic_service.analyze_snapshot(original)
    assert report.conclusions == ()
    assert evaluation(report, "ROUTE_005", "ipv4").status is E.NOT_APPLICABLE
    assert "private-host" not in repr(report)
    if route_command_failed:
        failure, partial = report.findings
        assert failure.rule_id == "SYS_001"
        assert partial.rule_id == "SYS_006"
        assert evaluation(report, "ROUTE_001", "ipv4").status is E.INSUFFICIENT_DATA
        assert evaluation(report, "ROUTE_002", "ipv4").status is E.INSUFFICIENT_DATA
        assert "example raw routing failure" not in repr(report)
    else:
        present, multiple, special = report.findings
        assert present.finding_id == "ROUTE_001.ipv4"
        assert multiple.finding_id == "ROUTE_003.ipv4"
        assert special.finding_id == "ROUTE_006.ipv4"
        assert Evidence("routing", "metric", 200, "ipv4.default.2") in multiple.evidence
        assert Evidence("routing", "gateway", None, "ipv4.default.2") in multiple.evidence
        assert Evidence("routing", "route_type", "blackhole", "ipv4.default.3") in special.evidence
        assert evaluation(report, "ROUTE_004", "ipv4").status is E.NOT_MATCHED


def test_named_loopback_state_and_icmp_loss_have_independent_evidence(monkeypatch):
    ping_runner = Mock(return_value=CommandResult(
        ["ping"], "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\n"
        "3 packets transmitted, 0 received, 100% packet loss, time 2000ms\n", "", 1, 0.0,
    ))
    monkeypatch.setattr(icmp_collector, "run_command", ping_runner)
    snapshot, runner = collect_interface_sections(monkeypatch, ping_targets=("localhost",))
    loopback = snapshot.interface_statistics.value.interfaces[0]
    loopback.administrative_up = False
    loopback.operational_state = "DOWN"
    ping_runner.assert_called_once()
    ping_runner.reset_mock()

    report = diagnostic_service.analyze_snapshot(snapshot)

    runner.assert_not_called()
    ping_runner.assert_not_called()
    configuration, = findings(report, "IFACE_003")
    measurement, = findings(report, "NET_001")
    assert configuration.target == "lo"
    assert measurement.target == "ping.localhost"
    assert configuration.evidence[0].operation_id == "interface_statistics"
    assert measurement.evidence[0].operation_id == "ping.localhost"
    conclusion, = report.conclusions
    assert conclusion.conclusion_id == "CORR_002.localhost"
    assert conclusion.supporting_findings == (configuration.finding_id, measurement.finding_id)


@pytest.mark.parametrize("filename, dns_rule", [("dig_nxdomain.txt", "DNS_005"), ("dig_servfail.txt", "DNS_006")])
def test_same_name_dns_correlation_uses_both_collected_operations(monkeypatch, filename, dns_rule):
    output = FIXTURES.joinpath("dns", filename).read_text(encoding="utf-8")

    def run_dns(arguments, **options):
        assert arguments[-1] == "example.com"
        if arguments[0] == "getent":
            return CommandResult(arguments, "", "", 2, 0.0)
        assert arguments[0] == "dig"
        return CommandResult(arguments, output, "", 0, 0.0)

    runner = Mock(side_effect=run_dns)
    monkeypatch.setattr(dns_collector, "run_command", runner)
    monkeypatch.setattr(snapshot_collector, "_is_linux", Mock(return_value=True))
    request = dict(NOTHING_ELSE)
    request.update(include_dns_query=True, include_dns_latency=True)
    snapshot = diagnostic_service.collect_diagnostic_snapshot(**request, ping_targets=(), dns_hostname="example.com")
    assert runner.call_count == 2
    runner.reset_mock()
    runner.side_effect = AssertionError("Correlation cannot run diagnostic commands")

    report = diagnostic_service.analyze_snapshot(snapshot)

    runner.assert_not_called()
    conclusion, = report.conclusions
    assert conclusion.conclusion_id == "CORR_003.name_lookup"
    assert conclusion.supporting_findings == ("DNS_001.query", dns_rule + ".latency")
