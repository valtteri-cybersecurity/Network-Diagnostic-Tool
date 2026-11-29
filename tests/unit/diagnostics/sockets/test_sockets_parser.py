from contextlib import contextmanager
from pathlib import Path

import pytest

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.diagnostics.sockets import parser as sockets_parser
from network_diagnostic.diagnostics.sockets.models import ListeningSocket


FIXTURES = Path(__file__).parents[3] / "fixtures"


NETWORK_FIXTURES = FIXTURES / "network"


@contextmanager
def parsing_error(message):
    with pytest.raises(ParsingError) as caught:
        yield
    assert str(caught.value) == message


@pytest.mark.parametrize("text, expected", [("0", 0), ("1", 1), ("22", 22), ("65535", 65535), ("00022", 22)])
def test_parse_port_accepts_decimal_ports_in_range(text, expected):
    assert sockets_parser.parse_port(text) == expected


@pytest.mark.parametrize("text", [
    "", "65536", "99999", "123456", "-1", "+22", " 22", "22 ", "22.0", "0x16", "*",
    "\u0662\u0662", "22\n", 22, 22.0, None, True,
])
def test_parse_port_rejects_invalid_values(text):
    with parsing_error("Invalid port number"):
        sockets_parser.parse_port(text)


def test_parse_ss_output_reads_ipv4_ipv6_and_wildcard_sockets():
    lines = (NETWORK_FIXTURES / "ss_sockets.txt").read_text(encoding="utf-8").splitlines()

    result = sockets_parser.parse_ss_output(lines)

    assert result == [
        ListeningSocket(
            protocol="udp",
            state="UNCONN",
            local_address="127.0.0.53%lo",
            local_port="53",
            peer_address="0.0.0.0",
            peer_port="*",
        ),
        ListeningSocket(
            protocol="udp",
            state="UNCONN",
            local_address="[fe80::1%enp3s0]",
            local_port="546",
            peer_address="[::]",
            peer_port="*",
        ),
        ListeningSocket(
            protocol="tcp",
            state="LISTEN",
            local_address="0.0.0.0",
            local_port="22",
            peer_address="0.0.0.0",
            peer_port="*",
        ),
        ListeningSocket(
            protocol="tcp",
            state="LISTEN",
            local_address="[::]",
            local_port="22",
            peer_address="[::]",
            peer_port="*",
        ),
        ListeningSocket(
            protocol="tcp",
            state="LISTEN",
            local_address="[2001:db8::10]",
            local_port="443",
            peer_address="[::]",
            peer_port="*",
        ),
        ListeningSocket(
            protocol="tcp",
            state="LISTEN",
            local_address="*",
            local_port="8080",
            peer_address="*",
            peer_port="*",
        ),
    ]


def test_parse_ss_output_skips_header_and_empty_lines_and_ignores_process_column():
    lines = [
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port",
        "", "   ",
        'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("python",pid=1234,fd=3))',
    ]

    result = sockets_parser.parse_ss_output(lines)

    assert result == [
        ListeningSocket(
            protocol="tcp",
            state="LISTEN",
            local_address="127.0.0.1",
            local_port="8080",
            peer_address="0.0.0.0",
            peer_port="*",
        ),
    ]


def test_parse_ss_output_with_empty_input():
    result = sockets_parser.parse_ss_output([])

    assert result == []


def test_parse_ss_output_keeps_unknown_protocol_with_valid_endpoints():
    # Unknown protocols are not parser errors; analysis filters them.
    result = sockets_parser.parse_ss_output(["sctp LISTEN 0 128 192.0.2.10:9899 *:*"])

    assert result == [
        ListeningSocket(
            protocol="sctp",
            state="LISTEN",
            local_address="192.0.2.10",
            local_port="9899",
            peer_address="*",
            peer_port="*",
        ),
    ]


@pytest.mark.parametrize("line", [
    "sctp LISTEN 0 128 invalid:not-a-port *:*",
    "tcp LISTEN 0 128 0.0.0.0:65536 0.0.0.0:*",
    "tcp LISTEN 0 128 0.0.0.0:-1 0.0.0.0:*",
    "tcp LISTEN 0 128 0.0.0.0:+22 0.0.0.0:*",
    "tcp LISTEN 0 128 0.0.0.0:123456 0.0.0.0:*",
    "tcp LISTEN 0 128 0.0.0.0: 0.0.0.0:*",
    "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:http",
    "tcp LISTEN 0 128 not-an-address:22 0.0.0.0:*",
    "tcp LISTEN 0 128 999.1.2.3:22 0.0.0.0:*",
    "tcp LISTEN 0 128 [2001:db8::zz]:22 [::]:*",
    "tcp LISTEN 0 128 [::1%-f]:22 [::]:*",
    "tcp LISTEN 0 128 127.0.0.1%:22 0.0.0.0:*",
    "tcp LISTEN 0 128 0.0.0.0:22 999.1.2.3:*",
    "tcp LISTEN 0 128 \u0661.0.0.1:22 0.0.0.0:*",
    "tcp LISTEN 0 128 [::1:22 [::]:*",
    "tcp LISTEN 0 128 [::1]x:22 [::]:*",
    "tcp LISTEN 0 128 [fe80::1%eth0]%eth0:22 [::]:*",
    "tcp LISTEN 0 128 []:22 [::]:*",
])
def test_parse_ss_output_rejects_invalid_ports_and_addresses(line):
    valid = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"

    with parsing_error("Unrecognized line in ss output"):
        sockets_parser.parse_ss_output([line, valid])


@pytest.mark.parametrize("endpoint, address, port", [
    ("0.0.0.0:0", "0.0.0.0", "0"),
    ("0.0.0.0:65535", "0.0.0.0", "65535"),
    ("[::ffff:127.0.0.1]:631", "[::ffff:127.0.0.1]", "631"),
    ("[::1]:631", "[::1]", "631"),
    ("*%lo:53", "*%lo", "53"),
    ("0.0.0.0%wlp2s0:68", "0.0.0.0%wlp2s0", "68"),
    ("[fe80::1]%enp3s0:546", "[fe80::1]%enp3s0", "546"),
    ("[::]%enp3s0:546", "[::]%enp3s0", "546"),
])
def test_parse_ss_output_accepts_port_limits_and_address_forms(endpoint, address, port):
    result = sockets_parser.parse_ss_output([f"udp UNCONN 0 0 {endpoint} *:*"])

    assert result == [
        ListeningSocket(
            protocol="udp", state="UNCONN", local_address=address, local_port=port,
            peer_address="*", peer_port="*",
        ),
    ]


def test_parse_ss_output_handles_unbracketed_ipv6():
    result = sockets_parser.parse_ss_output(["tcp LISTEN 0 128 2001:db8::10:443 :::*"])

    assert result == [
        ListeningSocket(
            protocol="tcp",
            state="LISTEN",
            local_address="2001:db8::10",
            local_port="443",
            peer_address="::",
            peer_port="*",
        ),
    ]


def test_parse_ss_output_preserves_wildcard_local_port():
    lines = ["udp UNCONN 0 0 *:* *:*"]

    result = sockets_parser.parse_ss_output(lines)

    assert result == [ListeningSocket(
        protocol="udp",
        state="UNCONN",
        local_address="*",
        local_port="*",
        peer_address="*",
        peer_port="*",
    )]


@pytest.mark.parametrize("line", [
    "tcp LISTEN 0 128",
    "tcp LISTEN 0 128 missing-port 0.0.0.0:*",
    "tcp LISTEN 0 128 0.0.0.0:22 missing-port",
])
def test_parse_ss_output_rejects_unrecognized_lines_instead_of_hiding_them(line):
    valid = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"

    with parsing_error("Unrecognized line in ss output"):
        sockets_parser.parse_ss_output([valid, line])
