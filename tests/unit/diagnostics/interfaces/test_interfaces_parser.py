from contextlib import contextmanager
from pathlib import Path

import pytest

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.diagnostics.interfaces import parser as interfaces_parser
from network_diagnostic.diagnostics.interfaces.models import NetworkInterface


FIXTURES = Path(__file__).parents[3] / "fixtures"


NETWORK_FIXTURES = FIXTURES / "network"


@contextmanager
def parsing_error(message):
    with pytest.raises(ParsingError) as caught:
        yield
    assert str(caught.value) == message


@pytest.mark.parametrize("output, expected", [
    ("lo:connected\nenp4s0:disconnected\nwlp2s0:connected\n",
     [("lo", "connected"), ("enp4s0", "disconnected"), ("wlp2s0", "connected")]),
    ("enp3s0:connected (externally)\n", [("enp3s0", "connected (externally)")]),
    ("\n \nwl\\:an:connected\n", [("wl:an", "connected")]),
    ("", []),
])
def test_parse_nmcli_states_reads_device_state_pairs(output, expected):
    assert interfaces_parser.parse_nmcli_states(output) == expected


def test_parse_nmcli_output_accepts_empty_type_and_connection():
    lines = ["enp4s0::disconnected:"]

    result = interfaces_parser.parse_nmcli_output(lines)

    assert result == [
        NetworkInterface(device="enp4s0", interface_type="", state="disconnected", connection=""),
    ]


@pytest.mark.parametrize("line, expected", [
    ("enp3s0:ethernet:connected:Wired connection 1",
     ["enp3s0", "ethernet", "connected", "Wired connection 1"]),
    (r"wlp2s0:wifi:connected:Office\: WiFi\\Guest",
     ["wlp2s0", "wifi", "connected", "Office: WiFi\\Guest"]),
    ("enp3s0:ethernet:disconnected:", ["enp3s0", "ethernet", "disconnected", ""]),
    (":::", ["", "", "", ""]),
    ("", [""]),
    ("trailing\\", ["trailing\\"]),
    (r"name\\:state", ["name\\", "state"]),
])
def test_split_nmcli_fields_handles_escaped_and_empty_fields(line, expected):
    result = interfaces_parser.split_nmcli_fields(line)

    assert result == expected


def test_parse_nmcli_output_reads_devices_and_escaped_connections():
    lines = (NETWORK_FIXTURES / "nmcli_devices.txt").read_text(encoding="utf-8").splitlines()

    result = interfaces_parser.parse_nmcli_output(lines)

    assert result == [
        NetworkInterface(
            device="enp3s0",
            interface_type="ethernet",
            state="connected",
            connection="Wired connection 1",
        ),
        NetworkInterface(
            device="wlp2s0",
            interface_type="wifi",
            state="connected",
            connection="Office: WiFi\\Guest",
        ),
        NetworkInterface(
            device="lo",
            interface_type="loopback",
            state="connected (externally)",
            connection="lo",
        ),
        NetworkInterface(
            device="enp4s0",
            interface_type="ethernet",
            state="disconnected",
            connection="",
        ),
    ]


def test_parse_nmcli_output_skips_empty_lines_and_keeps_valid_ones():
    lines = ["", "  ", "lo:loopback:unmanaged:", ""]

    result = interfaces_parser.parse_nmcli_output(lines)

    assert result == [
        NetworkInterface(device="lo", interface_type="loopback", state="unmanaged", connection=""),
    ]


def test_parse_nmcli_output_with_empty_input():
    result = interfaces_parser.parse_nmcli_output([])

    assert result == []


@pytest.mark.parametrize("line", [
    "invalid", "enp3s0:ethernet:connected", "enp3s0:ethernet:connected:extra:field",
    ":ethernet:connected:Wired", "enp3s0:ethernet::Wired",
])
def test_parse_nmcli_output_rejects_unrecognized_line_instead_of_partial_list(line):
    lines = ["lo:loopback:unmanaged:", line]

    with parsing_error("Unrecognized line in nmcli output"):
        interfaces_parser.parse_nmcli_output(lines)


@pytest.mark.parametrize("output", [
    "invalid\nwlp2s0:connected\n", "wlp2s0:connected:extra\n", ":connected\n", "enp3s0:\n",
])
def test_parse_nmcli_states_rejects_unrecognized_line(output):
    with parsing_error("Unrecognized line in nmcli output"):
        interfaces_parser.parse_nmcli_states(output)
