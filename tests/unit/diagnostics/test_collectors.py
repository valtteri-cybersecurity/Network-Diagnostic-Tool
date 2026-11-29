import inspect
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from network_diagnostic.common.exceptions import CommandError
from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.diagnostics.icmp import collector as icmp_collector
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.diagnostics.routing import collector as routing_collector
from network_diagnostic.diagnostics.sockets import collector as sockets_collector
from network_diagnostic.infrastructure.command_runner import CommandResult


FIXTURE_DIRECTORY = Path(__file__).parents[2] / "fixtures" / "network"


@pytest.mark.parametrize("function, arguments, fixture_name", [
    (interfaces_collector.nmcli_status,
     ["nmcli", "-t", "-e", "yes", "-f", "DEVICE,TYPE,STATE,CONNECTION",
      "device", "status"], "nmcli_devices.txt"),
    (sockets_collector.get_listening_sockets, ["ss", "-H", "-tuln"], "ss_sockets.txt"),
    (routing_collector.get_ip_route, ["ip", "-4", "route"], "ip_route.txt"),
])
def test_command_collectors_return_output_lines(function, arguments, fixture_name, monkeypatch):
    output = (FIXTURE_DIRECTORY / fixture_name).read_text(encoding="utf-8")
    command = Mock(return_value=CommandResult(arguments, "\n" + output + "\n", "", 0, 0.0))
    for module in (interfaces_collector, routing_collector, sockets_collector):
        monkeypatch.setattr(module, "run_command", command)

    result = function()

    assert result == output.splitlines()
    command.assert_called_once_with(arguments, deadline=None)


@pytest.mark.parametrize("function", [
    interfaces_collector.nmcli_status, sockets_collector.get_listening_sockets, routing_collector.get_ip_route,
])
@pytest.mark.parametrize("output", ["", " \n\t"])
def test_command_collectors_with_empty_output(function, output, monkeypatch):
    command = Mock(return_value=CommandResult([], output, "", 0, 0.0))
    for module in (interfaces_collector, routing_collector, sockets_collector):
        monkeypatch.setattr(module, "run_command", command)

    result = function()

    assert result == []


@pytest.mark.parametrize("function", [
    interfaces_collector.nmcli_status, sockets_collector.get_listening_sockets, routing_collector.get_ip_route,
    routing_collector.get_hostname, interfaces_collector.get_network_plugin, routing_collector.get_gateway,
])
def test_command_collectors_propagate_command_errors(function, monkeypatch):
    error = CommandError("command unavailable")
    command = Mock(side_effect=error)
    for module in (interfaces_collector, routing_collector, sockets_collector):
        monkeypatch.setattr(module, "run_command", command)

    with pytest.raises(CommandError) as caught:
        function()

    assert caught.value is error


@pytest.mark.parametrize("function, arguments, fixture_name", [
    (interfaces_collector.nmcli_status,
     ["nmcli", "-t", "-e", "yes", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
     "nmcli_devices.txt"),
    (sockets_collector.get_listening_sockets, ["ss", "-H", "-tuln"], "ss_sockets.txt"),
    (routing_collector.get_ip_route, ["ip", "-4", "route"], "ip_route.txt"),
])
def test_network_collectors_integrate_shared_runner(function, arguments, fixture_name, subprocess_run):
    raw = (FIXTURE_DIRECTORY / fixture_name).read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess(arguments, 0, raw, "")

    result = function()

    assert result == raw.strip().splitlines()
    subprocess_run.assert_called_once()
    assert subprocess_run.call_args.args == (arguments,)
    assert subprocess_run.call_args.kwargs["timeout"] == 10
    # Changed in Phase 14C.0: shell is no longer a parameter (the runner hardcodes shell=False).
    assert "shell" not in subprocess_run.call_args.kwargs
    assert subprocess_run.call_args.kwargs["executable"] == f"/usr/bin/{arguments[0]}"
    assert subprocess_run.call_args.kwargs["env"]["LC_ALL"] == "C"


def test_core_functions_take_the_deadline_by_keyword_or_position_with_a_default_of_none():
    functions = [
        interfaces_collector.nmcli_status, sockets_collector.get_listening_sockets, routing_collector.get_ip_route, routing_collector.get_hostname,
        routing_collector.get_ip, routing_collector.get_gateway, icmp_collector.ping_localhost, icmp_collector.ping_gateway, icmp_collector.ping_internet,
        icmp_collector.ping_internet_dns, icmp_collector.ping_target, icmp_collector.run_ping_diagnostic, dns_collector.dns_run, dns_collector.dns_query,
        dns_collector.dns_latency, dns_collector.lookup_address_family, dns_collector.lookup_addresses,
    ]
    for function in functions:
        assert inspect.signature(function).parameters["deadline"].default is None
