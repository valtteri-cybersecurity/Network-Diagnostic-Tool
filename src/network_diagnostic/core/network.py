from network_diagnostic.core.command_runner import run_command
from network_diagnostic.core.models import InterfaceStatisticsReport, LocalIpConfiguration
from network_diagnostic.core.parsers import (
    parse_default_gateway, parse_default_interface, parse_default_source,
    parse_interface_ipv4_address, parse_ip_address_json, parse_ip_link_statistics_json, parse_nmcli_states,
)


# Functions with a `deadline` keyword pass the optional time.monotonic()
# deadline of a collection to the Command Runner (see run_command()).


def nmcli_status(deadline=None):
    result = run_command(
        [
            "nmcli",
            "-t",
            "-e",
            "yes",
            "-f",
            "DEVICE,TYPE,STATE,CONNECTION",
            "device",
            "status"
        ],
        deadline=deadline,
    )

    return result.stdout.strip().splitlines()


def get_listening_sockets(deadline=None):
    result = run_command(["ss", "-H", "-tuln"], deadline=deadline)

    return result.stdout.strip().splitlines()


# NetworkManager device states that mean the device has an active connection.
# "connected (externally)" is a connection that NetworkManager did not create.
CONNECTED_STATES = ("connected", "connected (externally)")


def get_network_plugin():
    result = run_command(
        [
            "nmcli",
            "-t",
            "-e",
            "yes",
            "-f",
            "DEVICE,STATE",
            "device",
            "status"
        ]
    )

    for interface, state in parse_nmcli_states(result.stdout):
        if interface != "lo" and state in CONNECTED_STATES:
            return True

    return False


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


def get_local_ip_configuration(deadline=None) -> LocalIpConfiguration:
    """Return the IPv4 and IPv6 addresses of every local interface.

    One read-only command lists all interfaces. Raises CommandError when ip
    fails and ParsingError when its JSON output is malformed.
    """
    result = run_command(["ip", "-j", "address", "show"], deadline=deadline)

    return parse_ip_address_json(result.stdout)


def get_interface_statistics(deadline=None) -> InterfaceStatisticsReport:
    """Return MTU, states, flags and cumulative traffic counters of every interface.

    One read-only command lists all interfaces. Raises CommandError when ip
    fails and ParsingError when its JSON output is malformed.
    """
    result = run_command(["ip", "-j", "-s", "link", "show"], deadline=deadline)

    return parse_ip_link_statistics_json(result.stdout)
