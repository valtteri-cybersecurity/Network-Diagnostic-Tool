"""Parser for ss socket output."""

import ipaddress

from network_diagnostic.common.exceptions import ParsingError
from network_diagnostic.common.parsing import validated
from network_diagnostic.common.validation import (
    is_ascii_digits, validate_interface_name, validate_ipv4_address,
)
from network_diagnostic.diagnostics.sockets.models import ListeningSocket

MAX_PORT = 65535


def parse_port(text: str) -> int:
    """Return a decimal port number in the range 0-65535."""
    if not isinstance(text, str) or not 1 <= len(text) <= 5 or not is_ascii_digits(text):
        raise ParsingError("Invalid port number")
    if int(text) > MAX_PORT:
        raise ParsingError("Invalid port number")
    return int(text)


def _check_socket_address(address: str) -> None:
    # ss prints `*`, IPv4 or bracketed IPv6 addresses. An interface scope may be
    # inside the brackets (`[fe80::1%eth0]`) or after the address (`[fe80::1]%eth0`,
    # `0.0.0.0%eth0`, `*%lo`).
    host = address
    scope = None

    if host.startswith("["):
        closing = host.find("]")
        if closing == -1:
            raise ParsingError("Invalid socket address")
        suffix = host[closing + 1:]
        host = host[1:closing]
        if suffix:
            if not suffix.startswith("%"):
                raise ParsingError("Invalid socket address")
            scope = suffix[1:]

    if "%" in host:
        if scope is not None:
            raise ParsingError("Invalid socket address")
        host, scope = host.split("%", 1)

    if scope is not None:
        validated(validate_interface_name, scope, "socket address scope")

    if host == "*":
        return

    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ParsingError("Invalid socket address") from None
    else:
        validated(validate_ipv4_address, host, "socket address")


def _parse_socket_endpoint(text: str) -> tuple[str, str]:
    if ":" not in text:
        raise ParsingError("Missing socket port")

    address, port = text.rsplit(":", 1)
    if port != "*":
        parse_port(port)
    _check_socket_address(address)

    return address, port


def parse_ss_output(lines: list[str]) -> list[ListeningSocket]:
    """Return sockets from `ss -H -tuln` lines.

    Ports must be `*` or 0-65535, and addresses `*`, IPv4 or IPv6 with an
    optional `%interface` scope. Empty lines and a `Netid` header are skipped.
    Any other line that does not meet this raises ParsingError, so that a
    partial socket list is never reported as complete.
    """
    sockets = []

    for line in lines:
        parts = line.split()

        if not parts or parts[0] == "Netid":
            continue

        try:
            if len(parts) < 6:
                raise ParsingError("Missing socket fields")
            local_address, local_port = _parse_socket_endpoint(parts[4])
            peer_address, peer_port = _parse_socket_endpoint(parts[5])
        except ParsingError as error:
            raise ParsingError("Unrecognized line in ss output") from error

        sockets.append(ListeningSocket(
            protocol=parts[0], state=parts[1],
            local_address=local_address, local_port=local_port,
            peer_address=peer_address, peer_port=peer_port,
        ))

    return sockets
