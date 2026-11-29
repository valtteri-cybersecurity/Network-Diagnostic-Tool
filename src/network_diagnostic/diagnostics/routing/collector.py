"""Default route, gateway, interface address and hostname."""

from network_diagnostic.common.deadline import call_with_deadline
from network_diagnostic.common.exceptions import PART_ERRORS, diagnostic_error_code
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.routing.parser import (
    parse_default_gateway, parse_default_interface, parse_default_source,
    parse_interface_ipv4_address,
)
from network_diagnostic.infrastructure.command_runner import run_command

def get_ip_route(deadline=None):
    result = run_command(["ip", "-4", "route"], deadline=deadline)

    return result.stdout.strip().splitlines()


def get_hostname(deadline=None):
    result = run_command(["hostname"], deadline=deadline)

    return result.stdout.strip()


def get_ip(route_data, deadline=None):
    source = parse_default_source(route_data)

    if source is not None:
        return source

    interface = parse_default_interface(route_data)

    if interface is None:
        return None

    # parse_default_interface() has validated the name before the command runs.
    result = run_command(
        ["ip", "-4", "-o", "addr", "show", "dev", interface], deadline=deadline,
    )

    return parse_interface_ipv4_address(result.stdout)


def get_gateway(route_data=None, deadline=None):
    if route_data is None:
        route_data = get_ip_route(deadline=deadline)

    return parse_default_gateway(route_data)


def get_nic(route_data):
    return parse_default_interface(route_data)


def get_routing_snapshot(*, deadline: float | None = None) -> RoutingSnapshot:
    """Return the hostname, the default-route interface, IPv4 address and gateway.

    The routing table is read once. The hostname does not depend on it, so each
    is collected even if the other fails. The interface, address and gateway are
    read from the routing table only when it is available. Failed parts are
    recorded in `errors` (message) and `error_codes` (controlled code) instead
    of being raised. With a time.monotonic() `deadline`, a part that cannot
    start before it is recorded with the code "time_budget_exhausted".
    """
    snapshot = RoutingSnapshot()

    try:
        snapshot.routes = call_with_deadline(get_ip_route, (), deadline)
    except PART_ERRORS as error:
        _record_routing_error(snapshot, "routes", error)

    try:
        snapshot.hostname = call_with_deadline(get_hostname, (), deadline)
    except PART_ERRORS as error:
        _record_routing_error(snapshot, "hostname", error)

    if snapshot.routes is None:
        return snapshot

    try:
        snapshot.interface = get_nic(snapshot.routes)
    except PART_ERRORS as error:
        _record_routing_error(snapshot, "interface", error)

    # Only get_ip() may run a command (ip addr) when the route has no source.
    try:
        snapshot.ip_address = call_with_deadline(get_ip, (snapshot.routes,), deadline)
    except PART_ERRORS as error:
        _record_routing_error(snapshot, "ip_address", error)

    try:
        snapshot.gateway = get_gateway(snapshot.routes)
    except PART_ERRORS as error:
        _record_routing_error(snapshot, "gateway", error)

    return snapshot


def _record_routing_error(snapshot: RoutingSnapshot, name: str, error) -> None:
    snapshot.errors[name] = str(error)
    snapshot.error_codes[name] = diagnostic_error_code(error)
