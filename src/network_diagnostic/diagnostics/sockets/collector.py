"""Listening TCP and UDP sockets."""

from network_diagnostic.common.deadline import call_with_deadline
from network_diagnostic.diagnostics.sockets.analysis import (
    analyze_open_ports, count_open_ports, get_open_ports,
)
from network_diagnostic.diagnostics.sockets.models import ListeningPortReport
from network_diagnostic.diagnostics.sockets.parser import parse_ss_output
from network_diagnostic.infrastructure.command_runner import run_command

def get_listening_sockets(deadline=None):
    result = run_command(["ss", "-H", "-tuln"], deadline=deadline)

    return result.stdout.strip().splitlines()


def get_listening_ports(*, deadline: float | None = None) -> ListeningPortReport:
    """Return listening TCP and unconnected UDP sockets, their counts and service names.

    The result is all-or-nothing: an unrecognized `ss` line raises ParsingError
    so that a partial list is never presented as complete. Raises CommandError
    when ss fails.
    """
    rows = parse_ss_output(call_with_deadline(get_listening_sockets, (), deadline))
    sockets = get_open_ports(rows)

    return ListeningPortReport(
        sockets=sockets,
        counts=count_open_ports(sockets),
        services=analyze_open_ports(sockets),
    )
