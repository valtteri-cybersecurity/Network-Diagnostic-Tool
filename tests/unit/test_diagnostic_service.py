import inspect
import subprocess
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from network_diagnostic import diagnostic_service
from network_diagnostic.common.exceptions import (
    CommandError, CommandExecutionError, CommandNotFoundError, CommandOutputLimitError,
    CommandPermissionError, CommandStartError, CommandTimeoutError, CommandUntrustedError,
    DiagnosticError, ParsingError, TimeBudgetExhaustedError, TimeBudgetTimeoutError,
    ValidationError, diagnostic_error_code,
)
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.dns import analysis as dns_analysis
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsLatencyResult, DnsQueryResult, LatencyAnalysis,
)
from network_diagnostic.diagnostics.icmp import collector as icmp_collector
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.interfaces.models import NetworkInterface
from network_diagnostic.diagnostics.routing import collector as routing_collector
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets import collector as sockets_collector
from network_diagnostic.diagnostics.sockets.models import (
    ListeningPortReport, ListeningSocket, ServiceInfo, SocketCounts,
)
from network_diagnostic.diagnostics.system import collector as system_collector
from network_diagnostic.diagnostics.system.models import SystemInfo
from network_diagnostic.infrastructure.command_runner import CommandResult


FIXTURES = Path(__file__).parents[1] / "fixtures"


def completed(stdout, code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


@pytest.mark.parametrize("connected", [True, False])
def test_get_connection_status_returns_networkmanager_state(connected, monkeypatch):
    status = Mock(return_value=connected)
    monkeypatch.setattr(interfaces_collector, "get_network_plugin", status)

    result = diagnostic_service.get_connection_status()

    assert result is connected
    status.assert_called_once_with()


@pytest.mark.parametrize("error_type", [CommandNotFoundError, CommandTimeoutError, ParsingError])
def test_get_connection_status_propagates_errors(error_type, monkeypatch):
    monkeypatch.setattr(
        interfaces_collector, "get_network_plugin", Mock(side_effect=error_type("nmcli unavailable")),
    )

    with pytest.raises(error_type) as caught:
        diagnostic_service.get_connection_status()
    assert "nmcli unavailable" in str(caught.value)


def test_run_ping_diagnostic_returns_engine_report_unchanged(monkeypatch):
    report = PingResult(target="gateway", execution_status=ExecutionStatus.COMPLETED)
    diagnostic = Mock(return_value=report)
    monkeypatch.setattr(icmp_collector, "run_ping_diagnostic", diagnostic)

    result = diagnostic_service.run_ping_diagnostic("gateway")

    assert result is report
    diagnostic.assert_called_once_with("gateway")


def test_run_ping_diagnostic_returns_analysed_measurement(subprocess_run):
    raw = (FIXTURES / "ping" / "success.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(raw)

    result = diagnostic_service.run_ping_diagnostic("internet")

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.reachable is True
    assert result.packet_loss_status is PacketLossStatus.NO_LOSS
    assert result.latency_analysis == "OK"
    assert result.rtt_range_analysis == "Good"
    assert subprocess_run.call_args.args[0] == ["ping", "-n", "-c", "3", "-W", "2", "8.8.8.8"]


def test_run_ping_diagnostic_keeps_total_loss_as_completed_negative_result(subprocess_run):
    raw = (FIXTURES / "ping" / "total_loss.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(raw, code=1)

    result = diagnostic_service.run_ping_diagnostic("internet")

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.reachable is False
    assert result.packet_loss_status is PacketLossStatus.TOTAL_LOSS
    assert result.icmp_errors == 3
    assert result.avg_rtt_ms is None
    assert result.latency_analysis is None


@pytest.mark.parametrize("target, error", [
    ("router", "Unknown ping target: router"),
    (None, "Invalid ping target type: NoneType"),
])
def test_run_ping_diagnostic_reports_invalid_target_as_failed_result(target, error, subprocess_run):
    result = diagnostic_service.run_ping_diagnostic(target)

    assert result.execution_status is ExecutionStatus.FAILED
    assert result.error == error
    assert result.reachable is None
    subprocess_run.assert_not_called()


def test_run_ping_diagnostic_reports_timeout_without_raising(subprocess_run):
    subprocess_run.side_effect = subprocess.TimeoutExpired(["ping"], 10, output=b"partial\n")

    result = diagnostic_service.run_ping_diagnostic("localhost")

    assert result.execution_status is ExecutionStatus.TIMEOUT
    assert result.error == "ping timed out after 10 seconds."
    assert result.raw_output == "partial\n"
    assert result.packets_received is None


@pytest.mark.parametrize("arguments, hostname", [((), "google.com"), (("example.org",), "example.org")])
def test_run_dns_query_resolves_default_or_given_hostname(arguments, hostname, monkeypatch):
    report = DnsQueryResult(hostname=hostname, execution_status=ExecutionStatus.COMPLETED, resolved=True)
    query = Mock(return_value=report)
    monkeypatch.setattr(dns_collector, "dns_query", query)

    result = diagnostic_service.run_dns_query(*arguments)

    assert result is report
    query.assert_called_once_with(hostname)


def test_run_dns_query_returns_unresolved_name_as_completed_result(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=2)

    result = diagnostic_service.run_dns_query("missing.example")

    assert result == DnsQueryResult(
        hostname="missing.example", execution_status=ExecutionStatus.COMPLETED, resolved=False,
    )


def test_run_dns_query_rejects_invalid_hostname_before_command(subprocess_run):
    with pytest.raises(ValidationError):
        diagnostic_service.run_dns_query("-x")

    subprocess_run.assert_not_called()


def test_run_dns_query_propagates_command_error(subprocess_run):
    subprocess_run.side_effect = FileNotFoundError("missing")

    with pytest.raises(CommandNotFoundError) as caught:
        diagnostic_service.run_dns_query()
    assert "Required command not found: getent" in str(caught.value)


@pytest.mark.parametrize("latency", [0.0, 12.0])
def test_run_dns_latency_test_classifies_measured_latency(latency, monkeypatch):
    report = DnsLatencyResult(
        hostname="google.com", execution_status=ExecutionStatus.COMPLETED, dns_latency_ms=latency,
    )
    classification = LatencyAnalysis(latency_ms=latency, status="EXCELLENT")
    measure = Mock(return_value=report)
    classify = Mock(return_value=classification)
    monkeypatch.setattr(dns_collector, "dns_latency", measure)
    monkeypatch.setattr(dns_analysis, "dns_latency_analyzation", classify)

    result = diagnostic_service.run_dns_latency_test()

    assert result is report
    assert result.latency_analysis is classification
    measure.assert_called_once_with("google.com")
    classify.assert_called_once_with(report)


@pytest.mark.parametrize("status", [ExecutionStatus.COMPLETED, ExecutionStatus.FAILED, ExecutionStatus.TIMEOUT])
def test_run_dns_latency_test_does_not_classify_missing_latency(status, monkeypatch):
    report = DnsLatencyResult(hostname="example.org", execution_status=status)
    classify = Mock(side_effect=AssertionError("Missing latency must not be classified"))
    monkeypatch.setattr(dns_collector, "dns_latency", Mock(return_value=report))
    monkeypatch.setattr(dns_analysis, "dns_latency_analyzation", classify)

    result = diagnostic_service.run_dns_latency_test("example.org")

    assert result is report
    assert result.dns_latency_ms is None
    assert result.latency_analysis is None
    classify.assert_not_called()


def test_run_dns_latency_test_keeps_nxdomain_separate_from_fast_response(subprocess_run):
    raw = (FIXTURES / "dns" / "dig_nxdomain.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(raw)

    result = diagnostic_service.run_dns_latency_test("missing.example")

    assert result.execution_status is ExecutionStatus.COMPLETED
    assert result.dns_status == "NXDOMAIN"
    assert result.resolved is False
    assert result.latency_analysis == LatencyAnalysis(latency_ms=result.dns_latency_ms, status="EXCELLENT")


def test_run_dns_latency_test_returns_no_reply_as_timeout_result(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(";; connection timed out; no servers could be reached\n", code=9)

    result = diagnostic_service.run_dns_latency_test()

    assert result.execution_status is ExecutionStatus.TIMEOUT
    assert result.error == "No reply from DNS server"
    assert result.resolved is None
    assert result.latency_analysis is None


def test_run_dns_latency_test_rejects_invalid_hostname_before_command(subprocess_run):
    with pytest.raises(ValidationError):
        diagnostic_service.run_dns_latency_test("+trace")

    subprocess_run.assert_not_called()


def test_run_dns_latency_test_propagates_command_error(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("", code=10, stderr="internal error")

    with pytest.raises(CommandExecutionError):
        diagnostic_service.run_dns_latency_test()


def test_lookup_ip_addresses_checks_default_hostnames_in_order(monkeypatch):
    monkeypatch.setattr("network_diagnostic.common.deadline.monotonic", Mock(return_value=10.0))
    hostnames = ["google.com", "wikipedia.com", "example.com", "yle.fi"]
    reports = []
    expected_calls = []
    for name in hostnames:
        reports.append(DnsAddressResult(hostname=name, execution_status=ExecutionStatus.COMPLETED))
        expected_calls.append(call(name, deadline=90.0))
    check = Mock(side_effect=reports)
    monkeypatch.setattr(dns_collector, "lookup_addresses", check)

    result = diagnostic_service.lookup_ip_addresses()

    assert result == reports
    assert check.call_args_list == expected_calls


def completed_address_result(name, *, deadline):
    return DnsAddressResult(name, ExecutionStatus.COMPLETED)


@pytest.mark.parametrize("hostnames", [["example.org"], ("example.org", "192.0.2.1"), [], ()])
def test_lookup_ip_addresses_accepts_list_or_tuple(hostnames, monkeypatch):
    check = Mock(side_effect=completed_address_result)
    monkeypatch.setattr(dns_collector, "lookup_addresses", check)

    result = diagnostic_service.lookup_ip_addresses(hostnames)

    found_hostnames = []
    for item in result:
        found_hostnames.append(item.hostname)
    assert found_hostnames == list(hostnames)
    assert check.call_count == len(hostnames)


@pytest.mark.parametrize("hostnames", [
    ["example.org", "-f", "example.com"],
    ["example.org", None],
    ["example.org", "bad host"],
])
def test_lookup_ip_addresses_validates_all_hostnames_before_any_command(hostnames, monkeypatch, subprocess_run):
    check = Mock(side_effect=AssertionError("No lookup may run"))
    monkeypatch.setattr(dns_collector, "lookup_addresses", check)

    with pytest.raises(ValidationError):
        diagnostic_service.lookup_ip_addresses(hostnames)

    check.assert_not_called()
    subprocess_run.assert_not_called()


@pytest.mark.parametrize("hostnames", ["example.org", None, {"example.org"}])
def test_lookup_ip_addresses_rejects_non_sequence_input(hostnames, subprocess_run):
    with pytest.raises(ValidationError) as caught:
        diagnostic_service.lookup_ip_addresses(hostnames)
    assert "hostnames must be a list or tuple of strings" in str(caught.value)

    subprocess_run.assert_not_called()


@pytest.mark.parametrize("error, status", [
    (CommandTimeoutError("getent timed out after 10 seconds."), ExecutionStatus.TIMEOUT),
    (CommandNotFoundError("Required command not found: getent"), ExecutionStatus.FAILED),
    (CommandExecutionError("getent failed: exit code 3"), ExecutionStatus.FAILED),
    (CommandUntrustedError("Refusing to run getent: world-writable"), ExecutionStatus.FAILED),
    (CommandPermissionError("Could not execute getent: Permission denied"), ExecutionStatus.FAILED),
    (CommandStartError("Could not execute getent: Too many open files"), ExecutionStatus.FAILED),
    (CommandOutputLimitError("getent failed: stdout exceeded 262144 bytes"), ExecutionStatus.FAILED),
    (ParsingError("Invalid address in getent output"), ExecutionStatus.FAILED),
])
def test_lookup_ip_addresses_keeps_other_results_when_one_lookup_fails(error, status, monkeypatch):
    def respond(arguments, **kwargs):
        if arguments[2] == "broken.example":
            raise error
        if arguments[1] == "ahostsv4":
            return CommandResult(arguments, "192.0.2.1 STREAM x\n", "", 0, 0.0)
        return CommandResult(arguments, "", "", 2, 0.0)

    runner = Mock(side_effect=respond)
    monkeypatch.setattr(dns_collector, "run_command", runner)

    result = diagnostic_service.lookup_ip_addresses(["first.example", "broken.example", "last.example"])

    for index in (0, 2):
        assert result[index].execution_status is ExecutionStatus.COMPLETED
        assert result[index].ipv4_addresses == ["192.0.2.1"]
        assert result[index].ipv6_addresses == []
    broken = result[1]
    assert broken.hostname == "broken.example"
    assert broken.execution_status is status
    assert broken.error == str(error)
    assert broken.error_code == diagnostic_error_code(error)
    assert (broken.ipv4_addresses, broken.ipv6_addresses) == ([], [])
    for family in (broken.ipv4, broken.ipv6):
        assert family.execution_status is status
        assert family.addresses is None
        assert family.error_code == diagnostic_error_code(error)
    assert runner.call_count == 6


def test_lookup_ip_addresses_does_not_hide_programming_errors(monkeypatch):
    monkeypatch.setattr(dns_collector, "lookup_addresses", Mock(side_effect=TypeError("bug")))

    with pytest.raises(TypeError) as caught:
        diagnostic_service.lookup_ip_addresses(["example.org"])
    assert "bug" in str(caught.value)


def test_lookup_ip_addresses_continues_after_real_command_timeout(subprocess_run):
    def respond(arguments, **kwargs):
        if arguments[2] == "slow.example":
            raise subprocess.TimeoutExpired(arguments, 10)
        if arguments[1] == "ahostsv4":
            return completed("192.0.2.10 STREAM fast.example\n")
        return completed("", code=2)

    subprocess_run.side_effect = respond

    result = diagnostic_service.lookup_ip_addresses(["slow.example", "fast.example"])

    timeout = "getent timed out after 10 seconds."
    assert result == [
        DnsAddressResult(
            hostname="slow.example", execution_status=ExecutionStatus.TIMEOUT,
            error=timeout, error_code="command_timeout",
            ipv4=AddressFamilyResult(4, ExecutionStatus.TIMEOUT, None, "command_timeout", timeout),
            ipv6=AddressFamilyResult(6, ExecutionStatus.TIMEOUT, None, "command_timeout", timeout),
        ),
        DnsAddressResult(
            "fast.example", ExecutionStatus.COMPLETED, ["192.0.2.10"], [],
            ipv4=AddressFamilyResult(4, ExecutionStatus.COMPLETED, ["192.0.2.10"]),
            ipv6=AddressFamilyResult(6, ExecutionStatus.COMPLETED, []),
        ),
    ]


def test_get_listening_ports_builds_report_from_one_socket_listing(monkeypatch):
    raw = ["tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"]
    rows = [ListeningSocket(protocol="tcp", state="LISTEN", local_port="22")]
    sockets = [ListeningSocket(protocol="TCP", state="LISTEN", local_port="22")]
    counts = SocketCounts(tcp_count=1)
    services = [ServiceInfo(protocol="TCP", port=22, service_name="SSH")]
    collect = Mock(return_value=raw)
    parse = Mock(return_value=rows)
    select = Mock(return_value=sockets)
    count = Mock(return_value=counts)
    analyze = Mock(return_value=services)
    monkeypatch.setattr(sockets_collector, "get_listening_sockets", collect)
    monkeypatch.setattr(sockets_collector, "parse_ss_output", parse)
    monkeypatch.setattr(sockets_collector, "get_open_ports", select)
    monkeypatch.setattr(sockets_collector, "count_open_ports", count)
    monkeypatch.setattr(sockets_collector, "analyze_open_ports", analyze)

    result = diagnostic_service.get_listening_ports()

    assert result == ListeningPortReport(sockets=sockets, counts=counts, services=services)
    collect.assert_called_once_with()
    parse.assert_called_once_with(raw)
    select.assert_called_once_with(rows)
    count.assert_called_once_with(sockets)
    analyze.assert_called_once_with(sockets)


def test_get_listening_ports_integrates_real_socket_output(subprocess_run):
    raw = (FIXTURES / "network" / "ss_sockets.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(raw)

    result = diagnostic_service.get_listening_ports()

    tcp_count = 0
    udp_count = 0
    for item in result.sockets:
        if item.protocol == "TCP":
            tcp_count += 1
        if item.protocol == "UDP":
            udp_count += 1
    assert result.counts.tcp_count == tcp_count
    assert result.counts.udp_count == udp_count
    assert len(result.services) == len(result.sockets)
    for item in result.services:
        assert isinstance(item, ServiceInfo)
    subprocess_run.assert_called_once()
    assert subprocess_run.call_args.args[0] == ["ss", "-H", "-tuln"]


def test_get_listening_ports_returns_empty_report_for_no_sockets(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("")

    result = diagnostic_service.get_listening_ports()

    assert result == ListeningPortReport()


def test_get_listening_ports_does_not_return_partial_list_for_invalid_line(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        "tcp LISTEN 0 128 not-an-address:80 0.0.0.0:*\n"
    )

    with pytest.raises(ParsingError) as caught:
        diagnostic_service.get_listening_ports()
    assert "Unrecognized line in ss output" in str(caught.value)


def test_get_listening_ports_propagates_command_error(subprocess_run):
    subprocess_run.side_effect = FileNotFoundError("missing")

    with pytest.raises(CommandNotFoundError) as caught:
        diagnostic_service.get_listening_ports()
    assert "Required command not found: ss" in str(caught.value)


def test_get_routing_snapshot_reads_routing_table_once_and_shares_it(monkeypatch):
    routes = ["default via 192.0.2.1 dev enp3s0 src 192.0.2.10"]
    collect = Mock(return_value=routes)
    hostname = Mock(return_value="workstation")
    interface = Mock(return_value="enp3s0")
    address = Mock(return_value="192.0.2.10")
    gateway = Mock(return_value="192.0.2.1")
    monkeypatch.setattr(routing_collector, "get_ip_route", collect)
    monkeypatch.setattr(routing_collector, "get_hostname", hostname)
    monkeypatch.setattr(routing_collector, "get_nic", interface)
    monkeypatch.setattr(routing_collector, "get_ip", address)
    monkeypatch.setattr(routing_collector, "get_gateway", gateway)

    result = diagnostic_service.get_routing_snapshot()

    assert result == RoutingSnapshot(
        hostname="workstation", interface="enp3s0", ip_address="192.0.2.10",
        gateway="192.0.2.1", routes=routes, errors={},
    )
    collect.assert_called_once_with()
    hostname.assert_called_once_with()
    interface.assert_called_once_with(routes)
    address.assert_called_once_with(routes)
    gateway.assert_called_once_with(routes)


def test_get_routing_snapshot_integrates_route_commands(subprocess_run):
    route_output = (FIXTURES / "network" / "ip_route.txt").read_text(encoding="utf-8")
    responses = {
        ("ip", "-4", "route"): completed(route_output),
        ("hostname",): completed("workstation\n"),
        ("ip", "-4", "-o", "addr", "show", "dev", "enp3s0"): completed(
            (FIXTURES / "network" / "ip_address.txt").read_text(encoding="utf-8"),
        ),
    }

    def respond(arguments, **kwargs):
        return responses[tuple(arguments)]

    subprocess_run.side_effect = respond

    result = diagnostic_service.get_routing_snapshot()

    assert result == RoutingSnapshot(
        hostname="workstation", interface="enp3s0", ip_address="192.0.2.10", gateway="192.0.2.1",
        routes=route_output.strip().splitlines(), errors={},
    )
    values = []
    for item in subprocess_run.call_args_list:
        values.append(item.args[0])
    assert values == [
        ["ip", "-4", "route"], ["hostname"], ["ip", "-4", "-o", "addr", "show", "dev", "enp3s0"],
    ]


def test_get_routing_snapshot_keeps_hostname_when_routing_table_fails(monkeypatch):
    route_reader = Mock(side_effect=AssertionError("Route values need the routing table"))
    monkeypatch.setattr(
        routing_collector, "get_ip_route", Mock(side_effect=CommandNotFoundError("Required command not found: ip")),
    )
    monkeypatch.setattr(routing_collector, "get_hostname", Mock(return_value="workstation"))
    monkeypatch.setattr(routing_collector, "get_nic", route_reader)
    monkeypatch.setattr(routing_collector, "get_ip", route_reader)
    monkeypatch.setattr(routing_collector, "get_gateway", route_reader)

    result = diagnostic_service.get_routing_snapshot()

    assert result == RoutingSnapshot(
        hostname="workstation", routes=None, errors={"routes": "Required command not found: ip"},
        error_codes={"routes": "command_not_found"},
    )
    route_reader.assert_not_called()


def test_get_routing_snapshot_keeps_route_values_when_hostname_fails(subprocess_run):
    def respond(arguments, **kwargs):
        if arguments[0] == "hostname":
            raise subprocess.TimeoutExpired(arguments, 10)
        return completed("default via 192.0.2.1 dev enp3s0 src 192.0.2.10\n")

    subprocess_run.side_effect = respond

    result = diagnostic_service.get_routing_snapshot()

    assert result == RoutingSnapshot(
        hostname=None, interface="enp3s0", ip_address="192.0.2.10", gateway="192.0.2.1",
        routes=["default via 192.0.2.1 dev enp3s0 src 192.0.2.10"],
        errors={"hostname": "hostname timed out after 10 seconds."},
        error_codes={"hostname": "command_timeout"},
    )


def test_get_routing_snapshot_records_invalid_route_value_and_keeps_others(subprocess_run):
    responses = {
        "ip": completed("default via 192.0.2.1 dev -f src 192.0.2.10\n"),
        "hostname": completed("workstation\n"),
    }

    def respond(arguments, **kwargs):
        return responses[arguments[0]]

    subprocess_run.side_effect = respond

    result = diagnostic_service.get_routing_snapshot()

    assert result.hostname == "workstation"
    assert result.interface is None
    assert result.ip_address == "192.0.2.10"
    assert result.gateway == "192.0.2.1"
    assert result.errors == {"interface": "Invalid default route interface: Invalid interface name: '-f'"}
    values = []
    for item in subprocess_run.call_args_list:
        values.append(item.args[0])
    assert values == [["ip", "-4", "route"], ["hostname"]]


def test_get_routing_snapshot_records_address_command_failure(subprocess_run):
    def respond(arguments, **kwargs):
        if arguments[0] == "hostname":
            return completed("workstation\n")
        if arguments[:2] == ["ip", "-4"] and arguments[2] == "route":
            return completed("default via 192.0.2.1 dev enp3s0\n")
        return completed("", code=1, stderr="Device does not exist")

    subprocess_run.side_effect = respond

    result = diagnostic_service.get_routing_snapshot()

    assert result.interface == "enp3s0"
    assert result.gateway == "192.0.2.1"
    assert result.ip_address is None
    assert list(result.errors) == ["ip_address"]
    assert "Device does not exist" in result.errors["ip_address"]


def test_get_routing_snapshot_reports_missing_default_route_without_errors(subprocess_run):
    responses = {"ip": completed(""), "hostname": completed("workstation\n")}

    def respond(arguments, **kwargs):
        return responses[arguments[0]]

    subprocess_run.side_effect = respond

    result = diagnostic_service.get_routing_snapshot()

    assert result == RoutingSnapshot(hostname="workstation", routes=[], errors={})


def test_get_routing_snapshot_does_not_hide_programming_errors(monkeypatch):
    monkeypatch.setattr(routing_collector, "get_ip_route", Mock(return_value=[]))
    monkeypatch.setattr(routing_collector, "get_hostname", Mock(return_value="workstation"))
    monkeypatch.setattr(routing_collector, "get_nic", Mock(side_effect=AttributeError("bug")))

    with pytest.raises(AttributeError) as caught:
        diagnostic_service.get_routing_snapshot()
    assert "bug" in str(caught.value)


def test_get_routing_snapshot_returns_independent_results(monkeypatch):
    monkeypatch.setattr(
        routing_collector, "get_ip_route", Mock(side_effect=CommandError("ip failed")),
    )
    monkeypatch.setattr(routing_collector, "get_hostname", Mock(return_value="workstation"))

    first = diagnostic_service.get_routing_snapshot()
    second = diagnostic_service.get_routing_snapshot()

    assert first == second
    assert first is not second
    assert first.errors is not second.errors


def test_get_network_interfaces_parses_networkmanager_rows(monkeypatch):
    raw = ["enp3s0:ethernet:connected:Wired connection 1"]
    interfaces = [NetworkInterface("enp3s0", "ethernet", "connected", "Wired connection 1")]
    collect = Mock(return_value=raw)
    parse = Mock(return_value=interfaces)
    monkeypatch.setattr(interfaces_collector, "nmcli_status", collect)
    monkeypatch.setattr(interfaces_collector, "parse_nmcli_output", parse)

    result = diagnostic_service.get_network_interfaces()

    assert result is interfaces
    collect.assert_called_once_with()
    parse.assert_called_once_with(raw)


def test_get_network_interfaces_integrates_nmcli_output(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed(
        "enp3s0:ethernet:connected (externally):Wired connection 1\nlo:loopback:unmanaged:\n",
    )

    result = diagnostic_service.get_network_interfaces()

    assert result[0] == NetworkInterface("enp3s0", "ethernet", "connected (externally)", "Wired connection 1")
    assert result[1].device == "lo"
    subprocess_run.assert_called_once()


@pytest.mark.parametrize("error_type", [CommandNotFoundError, CommandTimeoutError, DiagnosticError])
def test_get_network_interfaces_propagates_errors(error_type, monkeypatch):
    monkeypatch.setattr(interfaces_collector, "nmcli_status", Mock(side_effect=error_type("nmcli failed")))

    with pytest.raises(error_type) as caught:
        diagnostic_service.get_network_interfaces()
    assert "nmcli failed" in str(caught.value)


def test_get_routing_snapshot_records_multipath_default_route_as_error(monkeypatch):
    # Phase 13 regression: a multipath default route left the interface, address
    # and gateway empty without any error, as if they did not exist.
    routes = ["default proto static metric 100", "\tnexthop via 192.0.2.1 dev enp3s0 weight 1"]
    monkeypatch.setattr(routing_collector, "get_ip_route", Mock(return_value=routes))
    monkeypatch.setattr(routing_collector, "get_hostname", Mock(return_value="host"))

    result = diagnostic_service.get_routing_snapshot()

    message = "Unsupported default route: no single output interface (for example, a multipath route)"
    assert result.routes == routes
    assert (result.interface, result.ip_address, result.gateway) == (None, None, None)
    assert result.errors == {"interface": message, "ip_address": message, "gateway": message}


def test_get_connection_status_reports_unrecognized_nmcli_output_as_error(subprocess_run):
    # Phase 13 regression: unrecognized lines were skipped, so unknown output
    # was reported as "no connected interface" instead of an error.
    subprocess_run.side_effect = None
    subprocess_run.return_value = completed("enp3s0 connected\n")

    with pytest.raises(ParsingError) as caught:
        diagnostic_service.get_connection_status()
    assert str(caught.value) == "Unrecognized line in nmcli output"


def test_get_system_info_exposes_core_observation(monkeypatch, subprocess_run, capsys):
    observation = SystemInfo(operating_system="Linux", hostname="fixture-host")
    collect = Mock(return_value=observation)
    monkeypatch.setattr(system_collector, "collect_system_info", collect)

    result = diagnostic_service.get_system_info()

    assert result is observation
    collect.assert_called_once_with()
    subprocess_run.assert_not_called()
    assert capsys.readouterr().out == ""


EXHAUSTED = "time_budget_exhausted"


def fixture_text(*parts):
    return FIXTURES.joinpath(*parts).read_text(encoding="utf-8")


def test_budget_is_keyword_only():
    parameter = inspect.signature(diagnostic_service.collect_diagnostic_snapshot).parameters["time_budget"]

    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is None


def test_routing_snapshot_service_function_records_budget_codes(monkeypatch):
    monkeypatch.setattr(routing_collector, "run_command", Mock(side_effect=TimeBudgetExhaustedError("not started")))

    result = diagnostic_service.get_routing_snapshot(deadline=5.0)

    assert result.error_codes == {"routes": EXHAUSTED, "hostname": EXHAUSTED}
    assert result.routes is None


def route_command_result(arguments, **options):
    return CommandResult(list(arguments), fixture_text("network", "ip_route.txt"), "", 0, 0.0)


@pytest.mark.parametrize("error", [TimeBudgetExhaustedError("x"), TimeBudgetTimeoutError("x")])
def test_a_budget_error_in_the_address_part_keeps_the_gateway_and_interface(error, monkeypatch):
    commands = Mock(side_effect=route_command_result)
    monkeypatch.setattr(routing_collector, "run_command", commands)
    monkeypatch.setattr(routing_collector, "get_ip", Mock(side_effect=error))

    result = diagnostic_service.get_routing_snapshot(deadline=5.0)

    assert result.error_codes == {"ip_address": diagnostic_error_code(error)}
    assert result.interface == "enp3s0"
    assert result.gateway == "192.0.2.1"
    assert result.ip_address is None


def test_routing_snapshot_service_function_passes_the_deadline_to_every_command(monkeypatch):
    commands = Mock(side_effect=route_command_result)
    monkeypatch.setattr(routing_collector, "run_command", commands)

    diagnostic_service.get_routing_snapshot(deadline=5.0)

    for call in commands.call_args_list:
        assert call.kwargs["deadline"] == 5.0
    assert commands.call_count == 3


def test_routing_snapshot_service_function_without_a_deadline_is_unchanged(monkeypatch):
    commands = Mock(side_effect=route_command_result)
    monkeypatch.setattr(routing_collector, "run_command", commands)

    diagnostic_service.get_routing_snapshot()

    for call in commands.call_args_list:
        assert call.kwargs == {"deadline": None}


def test_service_functions_take_the_deadline_as_a_keyword_only_argument():
    for function in (
        diagnostic_service.get_routing_snapshot, diagnostic_service.get_network_interfaces,
        diagnostic_service.get_listening_ports, diagnostic_service.run_ping_diagnostic,
    ):
        parameter = inspect.signature(function).parameters["deadline"]
        assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
        assert parameter.default is None


@pytest.mark.parametrize("options, hosts", [
    ({}, ["example.org"] * 5), ({"time_budget": True}, ["example.org"]),
    ({"time_budget": 0}, ["example.org"]), ({"time_budget": 601}, ["example.org"]),
    ({"time_budget": float("inf")}, ["example.org"]), ({"time_budget": None}, []),
])
def test_lookup_rejects_excess_targets_and_invalid_budgets(options, hosts, subprocess_run):
    with pytest.raises(ValidationError):
        diagnostic_service.lookup_ip_addresses(hosts, **options)
    subprocess_run.assert_not_called()


def test_lookup_budget_keeps_completed_family_and_skips_remaining_commands(monkeypatch, subprocess_run):
    clock = Mock(return_value=100.0)
    monkeypatch.setattr("network_diagnostic.common.deadline.monotonic", clock)
    monkeypatch.setattr("network_diagnostic.infrastructure.command_runner.time.monotonic", clock)

    def complete_first_family(arguments, **options):
        assert arguments == ["getent", "ahostsv4", "first.example"]
        assert options["timeout"] == 2.0
        clock.return_value = 103.0
        return completed("192.0.2.1 STREAM first.example\n")

    subprocess_run.side_effect = complete_first_family
    first, second = diagnostic_service.lookup_ip_addresses(["first.example", "second.example"], time_budget=2)
    assert first.ipv4_addresses == ["192.0.2.1"]
    assert first.ipv4.execution_status is ExecutionStatus.COMPLETED
    for family in (first.ipv6, second.ipv4, second.ipv6):
        assert family.execution_status is ExecutionStatus.SKIPPED
        assert family.error_code == "time_budget_exhausted"
    subprocess_run.assert_called_once()
