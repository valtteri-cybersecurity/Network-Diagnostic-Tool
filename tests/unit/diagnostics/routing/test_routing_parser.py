from contextlib import contextmanager
from pathlib import Path

import pytest

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.diagnostics.routing import parser as routing_parser


FIXTURES = Path(__file__).parents[3] / "fixtures"


NETWORK_FIXTURES = FIXTURES / "network"


@contextmanager
def parsing_error(message):
    with pytest.raises(ParsingError) as caught:
        yield
    assert str(caught.value) == message


def test_route_parsers_read_fixture():
    routes = (NETWORK_FIXTURES / "ip_route.txt").read_text(encoding="utf-8").splitlines()

    assert routing_parser.parse_default_gateway(routes) == "192.0.2.1"
    assert routing_parser.parse_default_interface(routes) == "enp3s0"
    assert routing_parser.parse_default_source(routes) is None


@pytest.mark.parametrize("routes", [[], [""], ["invalid"], ["192.0.2.0/24 dev enp3s0 src 192.0.2.10"],
                                    ["default via"], ["default dev"], ["default src"]])
def test_route_parsers_return_none_for_missing_values(routes):
    assert routing_parser.parse_default_gateway(routes) is None
    assert routing_parser.parse_default_interface(routes) is None
    assert routing_parser.parse_default_source(routes) is None


@pytest.mark.parametrize("parser, routes, error", [
    (routing_parser.parse_default_gateway, ["default via -f dev enp3s0"],
     "Invalid default gateway: Invalid IPv4 address: '-f'"),
    (routing_parser.parse_default_gateway, ["default via 0x7f.0.0.1 dev enp3s0"],
     "Invalid default gateway: Invalid IPv4 address: '0x7f.0.0.1'"),
    (routing_parser.parse_default_gateway, ["default via 2001:db8::1 dev enp3s0"],
     "Invalid default gateway: Invalid IPv4 address: '2001:db8::1'"),
    (routing_parser.parse_default_interface, ["default via 192.0.2.1 dev " + "a" * 16],
     "Invalid default route interface: Invalid interface name: '" + "a" * 16 + "'"),
    (routing_parser.parse_default_interface, ["default via 192.0.2.1 dev eth0;id"],
     "Invalid default route interface: Invalid interface name: 'eth0;id'"),
    (routing_parser.parse_default_source, ["default via 192.0.2.1 dev enp3s0 src 192.0.2.256"],
     "Invalid default route source address: Invalid IPv4 address: '192.0.2.256'"),
])
def test_route_parsers_reject_invalid_values(parser, routes, error):
    with parsing_error(error):
        parser(routes)


@pytest.mark.parametrize("output, expected", [
    ("2: enp3s0    inet 192.0.2.10/24 brd 192.0.2.255 scope global enp3s0\n", "192.0.2.10"),
    ("2: enp3s0 inet\n2: enp3s0 inet 192.0.2.11/24 scope global enp3s0\n", "192.0.2.11"),
    ("2: enp3s0 inet6 2001:db8::10/64 scope global\n", None),
    ("", None),
])
def test_parse_interface_ipv4_address_reads_first_address(output, expected):
    assert routing_parser.parse_interface_ipv4_address(output) == expected


def test_parse_interface_ipv4_address_reads_fixture():
    output = (NETWORK_FIXTURES / "ip_address.txt").read_text(encoding="utf-8")

    assert routing_parser.parse_interface_ipv4_address(output) == "192.0.2.10"


def test_parse_interface_ipv4_address_rejects_invalid_address():
    with parsing_error("Invalid interface address: Invalid IPv4 address: 'not-an-address'"):
        routing_parser.parse_interface_ipv4_address("2: enp3s0 inet not-an-address/24 scope global\n")


def test_route_parsers_read_all_values_from_lowest_metric_default_route():
    routes = [
        "default via 198.51.100.1 dev wlan0 proto dhcp src 198.51.100.10 metric 600",
        "default via 192.0.2.1 dev enp3s0 proto dhcp metric 100",
    ]

    assert routing_parser.parse_default_gateway(routes) == "192.0.2.1"
    assert routing_parser.parse_default_interface(routes) == "enp3s0"
    assert routing_parser.parse_default_source(routes) is None


@pytest.mark.parametrize("routes, expected", [
    (["default via 192.0.2.1 dev enp3s0 metric 100", "default dev ppp0"], "ppp0"),
    (["default via 192.0.2.1 dev enp3s0", "default via 198.51.100.1 dev wlan0"], "enp3s0"),
    (["default via 192.0.2.1 dev enp3s0 metric 5", "default via 198.51.100.1 dev wlan0 metric 5"], "enp3s0"),
    (["default dev", "default via 192.0.2.1 dev enp3s0 metric 100"], "enp3s0"),
    (["192.0.2.0/24 dev eth9 metric 0", "unreachable default metric 0",
      "default via 192.0.2.1 dev enp3s0 metric 100"], "enp3s0"),
])
def test_select_default_route_uses_lowest_metric_and_first_on_tie(routes, expected):
    route = routing_parser.select_default_route(routes)

    assert route[route.index("dev") + 1] == expected


@pytest.mark.parametrize("routes", [[], [""], ["192.0.2.0/24 dev enp3s0"], ["default via"],
                                    ["default via 192.0.2.1 metric"]])
def test_select_default_route_returns_none_without_complete_default_route(routes):
    assert routing_parser.select_default_route(routes) is None


@pytest.mark.parametrize("metric", ["-1", "1e3", "0x10", "4294967296", "fast"])
def test_select_default_route_rejects_invalid_metric(metric):
    with parsing_error("Invalid default route metric"):
        routing_parser.select_default_route([f"default via 192.0.2.1 dev enp3s0 metric {metric}"])


def test_select_default_route_skips_dead_route_with_lower_metric():
    # The kernel never uses a next hop marked dead, whatever its metric.
    routes = [
        "default via 198.51.100.1 dev wlan0 proto static metric 50 dead linkdown",
        "default via 192.0.2.1 dev enp3s0 proto dhcp metric 100",
    ]

    route = routing_parser.select_default_route(routes)

    assert route[route.index("dev") + 1] == "enp3s0"
    assert routing_parser.parse_default_gateway(routes) == "192.0.2.1"


def test_select_default_route_returns_none_when_only_dead_default_routes_exist():
    assert routing_parser.select_default_route(["default via 192.0.2.1 dev enp3s0 metric 100 dead"]) is None


@pytest.mark.parametrize("routes", [
    # `ip -4 route` prints the next hops of a multipath route on indented lines.
    ["default proto static metric 100",
     "\tnexthop via 192.0.2.1 dev enp3s0 weight 1",
     "\tnexthop via 198.51.100.1 dev wlan0 weight 1"],
    # A route that uses a nexthop group object.
    ["default nhid 100 proto static metric 100"],
    # Lines without an interface. iproute2 always prints `dev` for a single-path
    # unicast route; these inputs previously returned the gateway or None.
    ["default"], ["default via 192.0.2.1"],
])
def test_route_parsers_reject_default_route_without_single_next_hop(routes):
    message = "Unsupported default route: no single output interface (for example, a multipath route)"
    for parser in (routing_parser.select_default_route, routing_parser.parse_default_gateway,
                   routing_parser.parse_default_interface, routing_parser.parse_default_source):
        with parsing_error(message):
            parser(routes)


def test_select_default_route_ignores_multipath_route_with_higher_metric():
    routes = [
        "default via 192.0.2.1 dev enp3s0 metric 100",
        "default proto static metric 200",
        "\tnexthop via 198.51.100.1 dev wlan0 weight 1",
    ]

    assert routing_parser.parse_default_interface(routes) == "enp3s0"


@pytest.mark.parametrize("digits", [129, 5000])
def test_select_default_route_rejects_oversized_metric(digits):
    metric = "0" * (digits - 1) + "1"

    with parsing_error("Invalid default route metric"):
        routing_parser.select_default_route([f"default dev enp3s0 metric {metric}"])


@pytest.mark.parametrize("metric", ["0" * 127 + "1", "4294967295"])
def test_select_default_route_accepts_metric_boundaries(metric):
    route = f"default via 192.0.2.1 dev enp3s0 metric {metric}"

    assert routing_parser.select_default_route([route]) == route.split()
