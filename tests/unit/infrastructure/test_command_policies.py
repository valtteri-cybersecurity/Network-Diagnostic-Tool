import inspect
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.infrastructure import command_runner


def test_the_resolvectl_policy():
    policy = command_runner.COMMAND_POLICIES["resolvectl"]

    assert policy.max_timeout == 10
    assert policy.max_stdout_bytes == 256 * 1024
    assert policy.argument_forms == (("dns",),)


def test_the_dns_form_is_allowed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "Global:\n", "")

    result = command_runner.run_command(["resolvectl", "dns"])

    assert result.stdout == "Global:\n"
    assert subprocess_run.call_args.args[0] == ["resolvectl", "dns"]


def test_a_longer_timeout_than_the_policy_is_rejected(subprocess_run):
    with pytest.raises(ValidationError):
        command_runner.run_command(["resolvectl", "dns"], timeout=11)

    subprocess_run.assert_not_called()


@pytest.mark.parametrize("arguments", [
    ["resolvectl"],
    ["resolvectl", "dns", "eth0"],
    ["resolvectl", "dns", "eth0", "1.1.1.1"],
    ["resolvectl", "flush-caches"],
    ["resolvectl", "revert", "eth0"],
    ["resolvectl", "reset-server-features"],
    ["resolvectl", "status"],
    ["resolvectl", "domain"],
    ["resolvectl", "--json=short", "dns"],
    ["resolvectl", "DNS"],
    ["resolvectl", "dns", ""],
    ["resolvectl", "query", "example.org"],
    ["resolvectl", "dnsovertls", "eth0", "yes"],
])
def test_other_resolvectl_forms_are_rejected_before_resolution(arguments, monkeypatch, subprocess_run):
    resolve = Mock()
    monkeypatch.setattr(command_runner, "_resolve_executable", resolve)

    with pytest.raises(ValidationError):
        command_runner.run_command(arguments)

    resolve.assert_not_called()
    subprocess_run.assert_not_called()


COMMAND = ["ip", "-j", "-s", "link", "show"]


def test_the_statistics_form_is_allowed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "[]", "")

    result = command_runner.run_command(COMMAND)

    assert result.stdout == "[]"
    assert subprocess_run.call_args.args[0] == COMMAND


def test_the_statistics_form_is_in_the_ip_policy():
    forms = command_runner.COMMAND_POLICIES["ip"].argument_forms

    assert ("-j", "-s", "link", "show") in forms


@pytest.mark.parametrize("arguments", [
    ["ip", "link", "set", "eth0", "down"],
    ["ip", "link", "set", "dev", "eth0", "mtu", "9000"],
    ["ip", "-j", "-s", "link", "show", "dev", "eth0"],
    ["ip", "-j", "-s", "-s", "link", "show"],
    ["ip", "-s", "link", "show"],
    ["ip", "-j", "link", "show"],
    ["ip", "-j", "-s", "link"],
    ["ip", "-j", "-s", "link", "show", "eth0"],
    ["ip", "-j", "-s", "link", "delete", "eth0"],
])
def test_other_link_forms_are_rejected_before_resolution(arguments, monkeypatch, subprocess_run):
    resolve = Mock()
    monkeypatch.setattr(command_runner, "_resolve_executable", resolve)

    with pytest.raises(ValidationError):
        command_runner.run_command(arguments)

    resolve.assert_not_called()
    subprocess_run.assert_not_called()


def test_the_json_address_form_is_allowed(subprocess_run):
    subprocess_run.side_effect = None
    subprocess_run.return_value = subprocess.CompletedProcess([], 0, "[]", "")

    result = command_runner.run_command(["ip", "-j", "address", "show"])

    assert result.stdout == "[]"
    assert subprocess_run.call_args.args[0] == ["ip", "-j", "address", "show"]


def test_the_json_address_form_is_in_the_ip_policy():
    forms = command_runner.COMMAND_POLICIES["ip"].argument_forms

    assert ("-j", "address", "show") in forms


@pytest.mark.parametrize("arguments", [
    ["ip", "-j", "address", "show", "dev", "eth0"],
    ["ip", "address", "add", "192.0.2.1/24", "dev", "eth0"],
    ["ip", "-j", "address", "flush"],
    ["ip", "-j", "addr", "show"],
    ["ip", "-j", "address"],
    ["ip", "address", "show"],
    ["ip", "-j", "address", "show", "-s"],
    ["ip", "-j", "link", "set", "eth0", "down"],
    ["ip", "-j", "route", "show"],
    ["ip"],
])
def test_other_ip_forms_are_rejected_before_resolution(arguments, monkeypatch, subprocess_run):
    resolve = Mock()
    monkeypatch.setattr(command_runner, "_resolve_executable", resolve)

    with pytest.raises(ValidationError):
        command_runner.run_command(arguments)

    resolve.assert_not_called()
    subprocess_run.assert_not_called()


def test_deadline_is_keyword_only():
    parameter = inspect.signature(command_runner.run_command).parameters["deadline"]

    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is None


def test_remaining_seconds_is_the_deadline_minus_the_monotonic_clock(monkeypatch):
    monkeypatch.setattr(command_runner, "time", SimpleNamespace(monotonic=Mock(return_value=250.0)))

    assert command_runner._remaining_seconds(260.5) == 10.5
    assert command_runner._remaining_seconds(250.0) == 0.0
    assert command_runner._remaining_seconds(240.0) == -10.0
