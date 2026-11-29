from dataclasses import replace

import pytest

from network_diagnostic.diagnostics.sockets import analysis as sockets_analysis
from network_diagnostic.diagnostics.sockets.models import ListeningSocket, ServiceInfo, SocketCounts


def test_count_open_ports_counts_rows_and_normalizes_protocol_case():
    rows = [
        ListeningSocket(protocol="tcp", local_port="22"),
        ListeningSocket(protocol="TCP", local_port="22"),
        ListeningSocket(protocol="uDp", local_port="53"),
        ListeningSocket(protocol="sctp"),
        ListeningSocket(),
    ]

    result = sockets_analysis.count_open_ports(rows)

    assert result == SocketCounts(tcp_count=2, udp_count=1)


def test_count_open_ports_with_empty_input():
    result = sockets_analysis.count_open_ports([])

    assert result == SocketCounts(tcp_count=0, udp_count=0)


def test_analyze_open_ports_identifies_services_and_preserves_order():
    rows = [
        ListeningSocket(protocol="TCP", local_address="0.0.0.0", local_port="22"),
        ListeningSocket(protocol="UDP", local_address="127.0.0.53", local_port=53),
        ListeningSocket(protocol="TCP", local_address="[::]", local_port="65000"),
    ]

    result = sockets_analysis.analyze_open_ports(rows)

    assert result == [
        ServiceInfo(protocol="TCP", local_address="0.0.0.0", port=22, service_name="SSH"),
        ServiceInfo(
            protocol="UDP",
            local_address="127.0.0.53",
            port=53,
            service_name="Domain Name System (DNS)",
        ),
        ServiceInfo(protocol="TCP", local_address="[::]", port=65000, service_name="UNKNOWN"),
    ]


def test_analyze_open_ports_with_empty_input():
    result = sockets_analysis.analyze_open_ports([])

    assert result == []


@pytest.mark.parametrize("row", [
    ListeningSocket(),
    ListeningSocket(local_port=""),
    ListeningSocket(local_port="https"),
    ListeningSocket(local_port="22.5"),
    ListeningSocket(local_port="*"),
    ListeningSocket(local_port=None),
    ListeningSocket(local_port=[]),
])
def test_analyze_open_ports_skips_unconvertible_or_missing_ports(row):
    result = sockets_analysis.analyze_open_ports([row, ListeningSocket(local_port="443")])

    assert result == [
        ServiceInfo(protocol="UNKNOWN", local_address="UNKNOWN", port=443, service_name="HTTPS"),
    ]


# UDP is excluded because SSH is TCP only (see the phase 10 protocol test below).
@pytest.mark.parametrize("protocol", ["TCP", "sctp", ""])
def test_analyze_open_ports_preserves_protocol_and_names_service_by_port(protocol):
    rows = [ListeningSocket(protocol=protocol, local_port="22")]

    result = sockets_analysis.analyze_open_ports(rows)

    assert result == [
        ServiceInfo(protocol=protocol, local_address="UNKNOWN", port=22, service_name="SSH"),
    ]


def test_get_open_ports_filters_states_and_normalizes_case():
    rows = [
        ListeningSocket(protocol="tCp", state="listen", local_address="0.0.0.0", local_port="22"),
        ListeningSocket(protocol="uDp", state="unconn", local_address="[::]", local_port="53"),
        ListeningSocket(protocol="TCP", state="ESTAB"),
        ListeningSocket(protocol="TCP", state="UNCONN"),
        ListeningSocket(protocol="UDP", state="LISTEN"),
        ListeningSocket(protocol="sctp", state="LISTEN"),
        ListeningSocket(state="LISTEN"),
        ListeningSocket(protocol="tcp"),
        ListeningSocket(),
    ]

    result = sockets_analysis.get_open_ports(rows)

    assert result == [
        ListeningSocket(protocol="TCP", state="LISTEN", local_address="0.0.0.0", local_port="22"),
        ListeningSocket(protocol="UDP", state="UNCONN", local_address="[::]", local_port="53"),
    ]


def test_get_open_ports_preserves_missing_address_and_port():
    result = sockets_analysis.get_open_ports([ListeningSocket(protocol="tcp", state="LISTEN")])

    assert result == [
        ListeningSocket(
            protocol="TCP",
            state="LISTEN",
            local_address=None,
            local_port=None,
        ),
    ]


def test_get_open_ports_with_empty_input():
    result = sockets_analysis.get_open_ports([])

    assert result == []


def test_get_open_ports_preserves_duplicate_socket_rows():
    row = ListeningSocket(protocol="TCP", state="LISTEN", local_address="0.0.0.0", local_port="22")

    result = sockets_analysis.get_open_ports([row, replace(row)])

    assert result == [row, row]


def test_get_known_ports_contains_service_suggestions():
    result = sockets_analysis.get_known_ports()

    assert result[22] == "SSH"
    assert result[53] == "Domain Name System (DNS)"
    assert result[80] == "HTTP"
    assert result[443] == "HTTPS"
    assert result[3306] == "MySQL / MariaDB"
    assert result[51820] == "WireGuard (common default)"
    assert 65000 not in result
    all_values_match = True
    for port_item in result:
        if not (isinstance(port_item, int) and 1 <= port_item <= 65535):
            all_values_match = False
            break
    assert all_values_match
    all_values_match_2 = True
    for service_item in result.values():
        if not (isinstance(service_item, str) and service_item):
            all_values_match_2 = False
            break
    assert all_values_match_2


def test_get_known_ports_returns_an_independent_dictionary():
    first = sockets_analysis.get_known_ports()
    first[22] = "Changed"
    first[65000] = "Custom"

    second = sockets_analysis.get_known_ports()

    assert second[22] == "SSH"
    assert 65000 not in second


def test_get_open_ports_keeps_peer_information_and_wildcard_ports():
    socket = ListeningSocket(
        protocol="udp",
        state="UNCONN",
        local_address="*",
        local_port="*",
        peer_address="*",
        peer_port="*",
    )

    result = sockets_analysis.get_open_ports([socket])

    assert result == [replace(socket, protocol="UDP")]
    assert sockets_analysis.count_open_ports(result) == SocketCounts(tcp_count=0, udp_count=1)
    assert sockets_analysis.analyze_open_ports(result) == []


@pytest.mark.parametrize("port", ["0", "-1", "65536", "+22", " 22", "22.0", "", 22.9, 0, -1, 65536, None, True])
def test_analyze_open_ports_skips_invalid_or_out_of_range_ports(port):
    result = sockets_analysis.analyze_open_ports([ListeningSocket(local_port=port)])

    assert result == []


@pytest.mark.parametrize("port, service", [("1", "UNKNOWN"), ("22", "SSH"), ("65535", "UNKNOWN"), (1, "UNKNOWN"), (65535, "UNKNOWN")])
def test_analyze_open_ports_accepts_port_range_limits(port, service):
    result = sockets_analysis.analyze_open_ports([ListeningSocket(local_port=port)])

    assert result == [
        ServiceInfo(protocol="UNKNOWN", local_address="UNKNOWN", port=int(port), service_name=service),
    ]


@pytest.mark.parametrize("protocol, port, expected", [
    ("TCP", "68", "UNKNOWN"), ("UDP", "68", "DHCP client"),
    ("UDP", "22", "UNKNOWN"), ("TCP", "22", "SSH"),
    ("TCP", "51820", "UNKNOWN"), ("UDP", "445", "UNKNOWN"),
    ("TCP", "53", "Domain Name System (DNS)"), ("UDP", "53", "Domain Name System (DNS)"),
    ("UDP", "443", "HTTPS"), (None, "68", "DHCP client"),
])
def test_analyze_open_ports_names_single_protocol_services_only_for_their_protocol(protocol, port, expected):
    sockets = [ListeningSocket(protocol=protocol, state="LISTEN", local_address="0.0.0.0", local_port=port)]

    result = sockets_analysis.analyze_open_ports(sockets)

    assert result[0].service_name == expected
