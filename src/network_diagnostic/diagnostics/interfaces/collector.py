"""NetworkManager status, local IP configuration and interface statistics."""

from network_diagnostic.common.deadline import call_with_deadline
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceStatisticsReport, LocalIpConfiguration, NetworkInterface,
)
from network_diagnostic.diagnostics.interfaces.parser import (
    parse_ip_address_json, parse_ip_link_statistics_json, parse_nmcli_output, parse_nmcli_states,
)
from network_diagnostic.infrastructure.command_runner import run_command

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


def get_network_interfaces(*, deadline: float | None = None) -> list[NetworkInterface]:
    """Return NetworkManager device states and connection names.

    Raises CommandError when nmcli fails.
    """
    return parse_nmcli_output(call_with_deadline(nmcli_status, (), deadline))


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
