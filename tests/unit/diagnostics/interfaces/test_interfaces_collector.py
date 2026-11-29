from pathlib import Path
from unittest.mock import Mock

import pytest

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.diagnostics.interfaces import collector as interfaces_collector
from network_diagnostic.infrastructure.command_runner import CommandResult


FIXTURE_DIRECTORY = Path(__file__).parents[3] / "fixtures" / "network"


def test_get_network_plugin_detects_connected_non_loopback_interface(monkeypatch):
    output = (FIXTURE_DIRECTORY / "nmcli_states.txt").read_text(encoding="utf-8")
    command = Mock(return_value=CommandResult([], output, "", 0, 0.0))
    monkeypatch.setattr(interfaces_collector, "run_command", command)

    result = interfaces_collector.get_network_plugin()

    assert result is True
    command.assert_called_once_with(
        ["nmcli", "-t", "-e", "yes", "-f", "DEVICE,STATE", "device", "status"],
    )


@pytest.mark.parametrize("output, expected", [
    ("", False),
    (" \n", False),
    ("lo:connected\n", False),
    ("wlp2s0:disconnected\nenp3s0:unavailable\n", False),
    ("enp3s0:connecting (getting IP configuration)\n", False),
    ("lo:connected (externally)\n", False),
    (r"veth\:1:connected" + "\n", True),
])
def test_get_network_plugin_handles_interface_states(output, expected, monkeypatch):
    monkeypatch.setattr(interfaces_collector, "run_command", Mock(
        return_value=CommandResult([], output, "", 0, 0.0),
    ))

    result = interfaces_collector.get_network_plugin()

    assert result is expected


@pytest.mark.parametrize("output, expected", [
    ("enp3s0:connected (externally)\n", True),
    ("lo:connected (externally)\nenp3s0:disconnected\n", False),
    ("enp3s0:connecting (getting IP configuration)\n", False),
])
def test_get_network_plugin_accepts_externally_connected_interface(output, expected, monkeypatch):
    monkeypatch.setattr(interfaces_collector, "run_command", Mock(return_value=CommandResult([], output, "", 0, 0.0)))

    result = interfaces_collector.get_network_plugin()

    assert result is expected


@pytest.mark.parametrize("output", ["invalid\nwlp2s0:connected\n", "wlp2s0:connected:extra\n"])
def test_get_network_plugin_reports_unrecognized_output_instead_of_guessing(output, monkeypatch):
    # Phase 13: previously the first case returned True and the second False.
    monkeypatch.setattr(interfaces_collector, "run_command", Mock(return_value=CommandResult([], output, "", 0, 0.0)))

    with pytest.raises(ParsingError) as caught:
        interfaces_collector.get_network_plugin()
    assert str(caught.value) == "Unrecognized line in nmcli output"
