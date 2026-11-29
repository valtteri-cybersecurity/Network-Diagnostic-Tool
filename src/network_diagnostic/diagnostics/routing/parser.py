"""Parsers for the IPv4 routing table and interface address output."""

from typing import Optional

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.common.parsing import parse_count, validated
from network_diagnostic.common.validation import validate_interface_name, validate_ipv4_address

MAX_ROUTE_METRIC = 4294967295


_ROUTE_KEYWORDS = ("via", "dev", "src", "metric")


def select_default_route(route_lines: list[str]) -> Optional[list[str]]:
    """Return the fields of the IPv4 default route the kernel prefers, or None.

    The kernel uses the default route with the lowest metric. A route without a
    metric has metric 0, and the first listed route wins a tie. A line that ends
    with a keyword without its value is incomplete and skipped. Typed routes such
    as `unreachable default` do not start with `default` and are not candidates.
    A route marked `dead` is never used by the kernel and is skipped. A `linkdown`
    route is kept: the kernel uses it unless ignore_routes_with_linkdown is set.
    Gateway, interface and source address are all read from this one route.

    Raises ParsingError when the selected route has no `dev`, such as a multipath
    route (indented `nexthop` lines) or a nexthop group (`nhid`): it has no single
    gateway or interface. Policy routing rules are not evaluated.
    """
    selected = None
    selected_metric = 0

    for line in route_lines:
        parts = line.split()

        if not parts or parts[0] != "default" or parts[-1] in _ROUTE_KEYWORDS:
            continue

        if "dead" in parts:
            continue

        metric = 0
        if "metric" in parts:
            text = parts[parts.index("metric") + 1]
            metric = parse_count(text, "Invalid default route metric")
            if metric > MAX_ROUTE_METRIC:
                raise ParsingError("Invalid default route metric")

        if selected is None or metric < selected_metric:
            selected = parts
            selected_metric = metric

    if selected is not None and "dev" not in selected:
        raise ParsingError(
            "Unsupported default route: no single output interface (for example, a multipath route)"
        )

    return selected


def _default_route_value(route_lines: list[str], keyword: str) -> Optional[str]:
    route = select_default_route(route_lines)

    if route is None or keyword not in route:
        return None

    return route[route.index(keyword) + 1]


def parse_default_gateway(route_lines: list[str]) -> Optional[str]:
    """Return the validated IPv4 gateway (`via`) of the selected default route, or None."""
    gateway = _default_route_value(route_lines, "via")
    if gateway is None:
        return None
    return validated(validate_ipv4_address, gateway, "default gateway")


def parse_default_interface(route_lines: list[str]) -> Optional[str]:
    """Return the validated interface name (`dev`) of the selected default route, or None."""
    interface = _default_route_value(route_lines, "dev")
    if interface is None:
        return None
    return validated(validate_interface_name, interface, "default route interface")


def parse_default_source(route_lines: list[str]) -> Optional[str]:
    """Return the validated IPv4 source address (`src`) of the selected default route, or None."""
    source = _default_route_value(route_lines, "src")
    if source is None:
        return None
    return validated(validate_ipv4_address, source, "default route source address")


def parse_interface_ipv4_address(output: str) -> Optional[str]:
    """Return the first validated IPv4 address from `ip -4 -o addr show` output, or None."""
    for line in output.splitlines():
        parts = line.split()

        if "inet" in parts:
            index = parts.index("inet")

            if index + 1 < len(parts):
                address = parts[index + 1].split("/")[0]
                return validated(validate_ipv4_address, address, "interface address")

    return None
