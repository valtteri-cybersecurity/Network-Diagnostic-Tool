"""Conservative observations from the snapshot's IPv4 main-table text.

The snapshot validates the type of each route line, not its contents. Only
recognized default-route forms supply details. An unclassified line prevents
claims that depend on accounting for every default route.
"""

from dataclasses import dataclass
from ipaddress import IPv4Network, ip_address

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.common.validation import is_ascii_digits, validate_interface_name
from network_diagnostic.diagnostic_analysis.context import is_field_usable

SPECIAL_DEFAULT_TYPES = ("blackhole", "unreachable", "prohibit", "throw")
ROUTE_TYPES = ("unicast", "local", "broadcast", "multicast", "nat", "anycast", *SPECIAL_DEFAULT_TYPES)
ROUTE_FLAGS = ("onlink", "linkdown", "dead", "pervasive")
ROUTE_ATTRIBUTES = ("dev", "via", "metric", "proto", "scope", "src")
VIA_FAMILIES = {"inet": 4, "inet6": 6}
MAX_LINE_LENGTH = 1024
MAX_ROUTE_LINES = 16384
MAX_DEFAULT_ROUTES = 32
MAX_METRIC = 2**32 - 1


@dataclass(frozen=True)
class DefaultRoute:
    line_number: int
    route_type: str
    interface: str | None
    gateway: str | None
    gateway_family: int | None
    metric: int | None
    onlink: bool
    linkdown: bool
    dead: bool


@dataclass(frozen=True)
class DefaultRoutes:
    unicast: tuple
    special: tuple
    complete: bool


def _is_default_destination(destination):
    if destination == "default":
        return True
    try:
        return IPv4Network(destination).prefixlen == 0
    except ValueError:
        return None


def _default_attributes(tokens):
    attributes = {}
    position = 0
    while position < len(tokens):
        key = tokens[position]
        position += 1
        if key in attributes:
            return None
        if key in ROUTE_FLAGS:
            attributes[key] = True
            continue
        if key not in ROUTE_ATTRIBUTES or position == len(tokens):
            return None
        value = tokens[position]
        position += 1
        if key == "via" and value in VIA_FAMILIES:
            if position == len(tokens):
                return None
            attributes["via_family"] = VIA_FAMILIES[value]
            value = tokens[position]
            position += 1
        attributes[key] = value
    return attributes


def _metric(text):
    if text is None:
        return None
    if len(text) > 10 or not is_ascii_digits(text) or int(text) > MAX_METRIC:
        raise ValueError("Invalid route metric")
    return int(text)


def _gateway(attributes):
    value = attributes.get("via")
    if value is None:
        return None, None
    address = ip_address(value)
    if address.version != attributes.get("via_family", 4) or "%" in value:
        raise ValueError("Invalid gateway family or scope")
    return str(address), address.version


def _default_route(line_number, route_type, tokens):
    attributes = _default_attributes(tokens)
    if attributes is None:
        return None
    interface = attributes.get("dev")
    if route_type == "unicast" and interface is None:
        return None
    try:
        if interface is not None:
            validate_interface_name(interface)
        gateway, family = _gateway(attributes)
        source = attributes.get("src")
        if source is not None and ip_address(source).version != 4:
            return None
        metric = _metric(attributes.get("metric"))
    except (ValidationError, ValueError):
        return None
    return DefaultRoute(
        line_number, route_type, interface, gateway, family, metric,
        "onlink" in attributes, "linkdown" in attributes, "dead" in attributes,
    )


def ipv4_default_routes(result) -> DefaultRoutes | None:
    """Return bounded default-route observations, or None without captured rows."""
    if not is_field_usable(result, "routes") or result.value.routes is None:
        return None
    unicast = []
    special = []
    seen = set()
    complete = True
    for line_number, line in enumerate(result.value.routes, start=1):
        if line_number > MAX_ROUTE_LINES:
            complete = False
            break
        if len(line) > MAX_LINE_LENGTH or not line.isascii() or not line.replace("\t", " ").isprintable():
            complete = False
            continue
        tokens = line.split()
        route_type = "unicast"
        if tokens and tokens[0] in ROUTE_TYPES:
            route_type = tokens.pop(0)
        if not tokens:
            complete = False
            continue
        is_default = _is_default_destination(tokens[0])
        if is_default is None:
            complete = False
        if not is_default:
            continue
        if route_type != "unicast" and route_type not in SPECIAL_DEFAULT_TYPES:
            complete = False
            continue
        if len(seen) == MAX_DEFAULT_ROUTES:
            complete = False
            break
        key = (route_type, *tokens)
        if key in seen:
            complete = False
            continue
        route = _default_route(line_number, route_type, tokens[1:])
        if route is None:
            complete = False
            continue
        seen.add(key)
        if route_type == "unicast":
            unicast.append(route)
        else:
            special.append(route)
    return DefaultRoutes(tuple(unicast), tuple(special), complete)
