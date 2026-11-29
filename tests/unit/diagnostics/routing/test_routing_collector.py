import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from network_diagnostic.common.exceptions import CommandError, ParsingError
from network_diagnostic.diagnostics.routing import collector as routing_collector
from network_diagnostic.infrastructure.command_runner import CommandResult


FIXTURE_DIRECTORY = Path(__file__).parents[3] / "fixtures" / "network"


@pytest.mark.parametrize("output, expected", [
    ("workstation\n", "workstation"),
    ("  workstation.example.test  \n", "workstation.example.test"),
    ("", ""),
    (" \n\t", ""),
])
def test_get_hostname_strips_command_output(output, expected, monkeypatch):
    command = Mock(return_value=CommandResult(["hostname"], output, "", 0, 0.0))
    monkeypatch.setattr(routing_collector, "run_command", command)

    result = routing_collector.get_hostname()

    assert result == expected
    command.assert_called_once_with(["hostname"], deadline=None)


def test_get_ip_uses_default_route_source_without_running_command(monkeypatch):
    routes = ["", "192.0.2.0/24 dev enp3s0 src 192.0.2.99",
              "default via 192.0.2.1 dev enp3s0 src 192.0.2.10"]
    command = Mock(side_effect=AssertionError("No address command expected"))
    monkeypatch.setattr(routing_collector, "run_command", command)

    result = routing_collector.get_ip(routes)

    assert result == "192.0.2.10"
    command.assert_not_called()


def test_get_ip_falls_back_to_interface_and_uses_first_ipv4_address(monkeypatch):
    routes = (FIXTURE_DIRECTORY / "ip_route.txt").read_text(encoding="utf-8").splitlines()
    output = (FIXTURE_DIRECTORY / "ip_address.txt").read_text(encoding="utf-8")
    command = Mock(return_value=CommandResult([], output, "", 0, 0.0))
    monkeypatch.setattr(routing_collector, "run_command", command)

    result = routing_collector.get_ip(routes)

    assert result == "192.0.2.10"
    command.assert_called_once_with(["ip", "-4", "-o", "addr", "show", "dev", "enp3s0"], deadline=None)


@pytest.mark.parametrize("output", [
    "", " \n", "invalid output\n", "2: enp3s0 inet\n",
    "2: enp3s0 inet6 2001:db8::10/64 scope global\n",
])
def test_get_ip_returns_none_when_no_ipv4_address_is_available(output, monkeypatch):
    monkeypatch.setattr(routing_collector, "run_command", Mock(
        return_value=CommandResult([], output, "", 0, 0.0),
    ))

    result = routing_collector.get_ip(["default via 192.0.2.1 dev enp3s0 src"])

    assert result is None


def test_get_ip_skips_malformed_address_line_before_valid_address(monkeypatch):
    output = "invalid\n2: enp3s0 inet\n2: enp3s0 inet 192.0.2.10/24 scope global\n"
    monkeypatch.setattr(routing_collector, "run_command", Mock(
        return_value=CommandResult([], output, "", 0, 0.0),
    ))

    result = routing_collector.get_ip(["default dev enp3s0"])

    assert result == "192.0.2.10"


@pytest.mark.parametrize("routes", [
    [], [""], ["invalid output"],
    ["192.0.2.0/24 dev enp3s0 src 192.0.2.10"],
    ["default dev"],
])
def test_get_ip_without_default_interface_returns_none(routes, monkeypatch):
    command = Mock(side_effect=AssertionError("No address command expected"))
    monkeypatch.setattr(routing_collector, "run_command", command)

    result = routing_collector.get_ip(routes)

    assert result is None
    command.assert_not_called()


def test_get_ip_propagates_address_command_error(monkeypatch):
    error = CommandError("ip failed")
    monkeypatch.setattr(routing_collector, "run_command", Mock(side_effect=error))

    with pytest.raises(CommandError) as caught:
        routing_collector.get_ip(["default dev enp3s0"])

    assert caught.value is error


def test_get_gateway_reads_routes_when_not_provided(monkeypatch):
    routes = (FIXTURE_DIRECTORY / "ip_route.txt").read_text(encoding="utf-8").splitlines()
    route_command = Mock(return_value=routes)
    monkeypatch.setattr(routing_collector, "get_ip_route", route_command)

    result = routing_collector.get_gateway()

    assert result == "192.0.2.1"
    route_command.assert_called_once_with(deadline=None)


@pytest.mark.parametrize("routes, expected", [
    (["", "invalid", "192.0.2.0/24 dev enp3s0", "default via 192.0.2.1 dev enp3s0"],
     "192.0.2.1"),
    (["default via 192.0.2.1 dev enp3s0", "default via 198.51.100.1 dev wlan0"],
     "192.0.2.1"),
    (["default via", "default via 192.0.2.1 dev enp3s0"], "192.0.2.1"),
    ([], None),
    ([""], None),
    (["invalid"], None),
    (["192.0.2.0/24 dev enp3s0 src 192.0.2.10"], None),
    (["default dev ppp0 scope link"], None),
    (["default via"], None),
])
def test_get_gateway_uses_supplied_routes_without_querying(routes, expected, monkeypatch):
    route_command = Mock(side_effect=AssertionError("No route command expected"))
    monkeypatch.setattr(routing_collector, "get_ip_route", route_command)

    result = routing_collector.get_gateway(routes)

    assert result == expected
    route_command.assert_not_called()


@pytest.mark.parametrize("routes, expected", [
    (["", "invalid", "192.0.2.0/24 dev wrong", "default via 192.0.2.1 dev enp3s0"],
     "enp3s0"),
    (["default via 192.0.2.1 dev enp3s0", "default dev wlan0"], "enp3s0"),
    (["default dev", "default dev wlan0"], "wlan0"),
    (["default dev ppp0 scope link"], "ppp0"),
    ([], None),
    ([""], None),
    (["invalid"], None),
    (["192.0.2.0/24 dev enp3s0"], None),
    (["default dev"], None),
])
def test_get_nic_reads_first_available_default_route_interface(routes, expected):
    result = routing_collector.get_nic(routes)

    assert result == expected


def test_get_ip_integrates_address_query_with_shared_runner(subprocess_run):
    routes = (FIXTURE_DIRECTORY / "ip_route.txt").read_text(encoding="utf-8").splitlines()
    raw = (FIXTURE_DIRECTORY / "ip_address.txt").read_text(encoding="utf-8")
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, raw, "")

    result = routing_collector.get_ip(routes)

    assert result == "192.0.2.10"
    subprocess_run.assert_called_once()
    assert subprocess_run.call_args.args[0] == ["ip", "-4", "-o", "addr", "show", "dev", "enp3s0"]


@pytest.mark.parametrize("interface", ["-f", "--help", "a" * 16, "eth0;id", "+eth0", "..", "ethö"])
def test_get_ip_rejects_invalid_route_interface_before_address_command(interface, subprocess_run):
    with pytest.raises(ParsingError) as caught:
        routing_collector.get_ip([f"default via 192.0.2.1 dev {interface}"])
    assert str(caught.value).startswith("Invalid default route interface: Invalid interface name: ")

    subprocess_run.assert_not_called()


def test_get_ip_validates_interface_only_when_address_command_is_needed(subprocess_run):
    result = routing_collector.get_ip(["default via 192.0.2.1 dev -f src 192.0.2.10"])

    assert result == "192.0.2.10"
    subprocess_run.assert_not_called()


@pytest.mark.parametrize("function, routes, error", [
    (routing_collector.get_gateway, ["default via not-an-address dev enp3s0"],
     "Invalid default gateway: Invalid IPv4 address: 'not-an-address'"),
    (routing_collector.get_gateway, ["default via 999.1.2.3 dev enp3s0"],
     "Invalid default gateway: Invalid IPv4 address: '999.1.2.3'"),
    (routing_collector.get_nic, ["default via 192.0.2.1 dev -f"],
     "Invalid default route interface: Invalid interface name: '-f'"),
    (routing_collector.get_ip, ["default dev enp3s0 src not-an-address"],
     "Invalid default route source address: Invalid IPv4 address: 'not-an-address'"),
])
def test_route_values_are_validated_before_use(function, routes, error, subprocess_run):
    with pytest.raises(ParsingError) as caught:
        function(routes)

    assert str(caught.value) == error
    subprocess_run.assert_not_called()


@pytest.mark.parametrize("output, address", [
    ("2: enp3s0    inet 999.1.2.3/24 scope global enp3s0\n", "999.1.2.3"),
    ("2: enp3s0    inet not-an-address/24 scope global enp3s0\n", "not-an-address"),
])
def test_get_ip_rejects_invalid_interface_address_output(output, address, subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, output, "")

    with pytest.raises(ParsingError) as caught:
        routing_collector.get_ip(["default via 192.0.2.1 dev enp3s0"])

    assert str(caught.value) == f"Invalid interface address: Invalid IPv4 address: {address!r}"


def test_get_ip_reads_address_from_selected_default_route(monkeypatch):
    routes = ["default via 192.0.2.1 dev enp3s0 metric 100",
              "default via 198.51.100.1 dev wlan0 src 198.51.100.10 metric 600"]
    command = Mock(return_value=CommandResult(
        [], "2: enp3s0    inet 192.0.2.10/24 brd 192.0.2.255 scope global enp3s0\n", "", 0, 0.0,
    ))
    monkeypatch.setattr(routing_collector, "run_command", command)

    result = routing_collector.get_ip(routes)

    assert result == "192.0.2.10"
    assert routing_collector.get_nic(routes) == "enp3s0"
    assert routing_collector.get_gateway(routes) == "192.0.2.1"
    command.assert_called_once_with(["ip", "-4", "-o", "addr", "show", "dev", "enp3s0"], deadline=None)
