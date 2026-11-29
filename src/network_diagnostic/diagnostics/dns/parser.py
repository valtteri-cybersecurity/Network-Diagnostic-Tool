"""Parsers for getent, dig, resolv.conf and resolvectl output."""

import ipaddress
from typing import Optional

from network_diagnostic.common.exceptions import ParsingError, ValidationError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.parsing import parse_count, parse_non_negative_number
from network_diagnostic.common.validation import (
    ASCII_DIGITS, has_only_characters, is_ascii_digits, validate_interface_name,
)
from network_diagnostic.diagnostics.dns.models import (
    DnsConfiguration, DnsLatencyResult, LinkDnsServers, is_valid_search_domain,
)

def _is_dns_status(text: str) -> bool:
    if not text or text[0] not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        return False
    return has_only_characters(text, "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + ASCII_DIGITS)


def _check_getent_address(text: str) -> None:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        raise ParsingError("Invalid address in getent output") from None


def parse_getent_hosts(output: str) -> Optional[str]:
    """Return the first address from `getent hosts` output, or None if there is none.

    Every non-empty line must start with a valid IPv4 or IPv6 address.
    """
    first_address = None

    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue

        _check_getent_address(parts[0])
        if first_address is None:
            first_address = parts[0]

    return first_address


def parse_getent_addresses(output: str, version: int) -> list[str]:
    """Return unique addresses of one IP version from `getent ahostsv4/ahostsv6` output.

    Invalid addresses and addresses of the other version are skipped. `getent
    ahostsv6` uses AI_V4MAPPED, so an IPv4-only name returns IPv4-mapped IPv6
    addresses (::ffff:a.b.c.d). They are IPv4 addresses and are skipped too.
    """
    addresses = []

    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue

        try:
            address = ipaddress.ip_address(parts[0])
        except ValueError:
            continue

        if address.version != version:
            continue
        if version == 6 and address.ipv4_mapped is not None:
            continue

        value = str(address)
        if value not in addresses:
            addresses.append(value)

    return addresses


def parse_getent_family_addresses(output: str, version: int) -> list[str]:
    """Return unique addresses of one IP version from `getent ahostsv4/ahostsv6` output.

    Strict version of parse_getent_addresses() for independent family lookups.
    Empty lines are skipped and IPv4-mapped IPv6 addresses (::ffff:a.b.c.d,
    from AI_V4MAPPED) are skipped in IPv6 output. Any other line whose first
    field is not an address of the requested version raises ParsingError, so
    that malformed output is never reported as an empty or complete result.
    """
    addresses = []

    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue

        try:
            address = ipaddress.ip_address(parts[0])
        except ValueError:
            raise ParsingError("Invalid address in getent output") from None

        if version == 6 and address.version == 6 and address.ipv4_mapped is not None:
            continue
        if address.version != version:
            raise ParsingError("Unexpected address family in getent output")

        value = str(address)
        if value not in addresses:
            addresses.append(value)

    return addresses


def _single_value(marker: str, output: str, description: str) -> Optional[str]:
    """Read repeated dig fields, keeping the original token/line boundaries."""
    values = []
    position = 0
    while True:
        found = output.find(marker, position)
        if found == -1:
            break
        start = found + len(marker)
        end = start
        if marker == "Query time:":
            while end < len(output) and output[end] != "\n":
                end += 1
        else:
            # dig's token fields allow Unicode whitespace, unlike resolv.conf.
            while start < len(output) and output[start].isspace():
                start += 1
            end = start
            while end < len(output) and output[end] != "," and not output[end].isspace():
                end += 1
        values.append(output[start:end])
        position = end
    if not values:
        return None
    for value in values:
        if value != values[0]:
            raise ParsingError(f"Conflicting DNS {description} values")
    return values[0]


def parse_dig_output(output: str, hostname: str) -> DnsLatencyResult:
    """Return the DNS response code, answer count and query time from `dig +stats` output.

    The response code and the query time are kept separate: a fast response
    does not mean that the name was resolved.
    """
    status = _single_value("status:", output, "response status")
    if status is None:
        raise ParsingError("Unable to parse DNS response status")
    if not _is_dns_status(status):
        raise ParsingError("Invalid DNS response status")

    answer_count = None
    answer_text = _single_value("ANSWER:", output, "answer count")
    if answer_text is not None:
        answer_count = parse_count(answer_text, "Invalid DNS answer count")

    latency = None
    time_text = _single_value("Query time:", output, "query time")
    if time_text is not None:
        time_text = time_text.strip()
        if not time_text.endswith("msec"):
            raise ParsingError("Invalid DNS query time")
        number_text = time_text[:-4].rstrip()
        latency = parse_non_negative_number(number_text, "Invalid DNS query time")

    resolved = None
    if status != "NOERROR":
        resolved = False
    elif answer_count is not None:
        resolved = answer_count > 0

    return DnsLatencyResult(
        hostname=hostname, execution_status=ExecutionStatus.COMPLETED,
        dns_status=status, resolved=resolved, dns_latency_ms=latency,
        answer_count=answer_count,
    )


def _nameserver_address(text: str) -> Optional[str]:
    """Return a normalized IP address, with an optional IPv6 interface scope, or None."""
    address_text = text
    scope = None
    if "%" in text:
        address_text, scope = text.split("%", 1)
    try:
        address = ipaddress.ip_address(address_text)
    except ValueError:
        return None
    if scope is None:
        return str(address)
    if address.version != 6:
        return None
    try:
        validate_interface_name(scope)
    except ValidationError:
        return None
    return f"{address}%{scope}"


def parse_resolv_conf(text: str) -> DnsConfiguration:
    """Return the nameservers and the effective search list of resolv.conf text.

    Follows resolv.conf(5) and the glibc reader: lines end only at "\n"; a
    line must start with its keyword in the first column (a line starting with
    a space or tab is ignored, like a comment line starting with "#" or ";");
    values are separated by spaces and tabs only. "nameserver" uses its first
    value, and "search" and "domain" replace each other (the last one wins;
    "domain X" means the search list [X]). "search ." means no search domains.
    A "search" or "domain" line without a value is counted and changes nothing.
    Other keywords, such as options and sortlist, are not collected. Invalid
    nameserver addresses and search domains are counted, not guessed.
    """
    configuration = DnsConfiguration(nameservers=[], search_domains=[])

    for line in text.split("\n"):
        if not line or line[0] in (" ", "\t", "#", ";"):
            continue
        parts = []
        for part in line.replace("\t", " ").split(" "):
            if part:
                parts.append(part)
        keyword = parts[0]
        values = parts[1:]

        if keyword == "nameserver":
            address = None
            if values:
                address = _nameserver_address(values[0])
            if address is None:
                configuration.rejected_nameserver_count += 1
            else:
                configuration.nameservers.append(address)
        elif keyword == "search" and not values:
            configuration.rejected_search_count += 1
        elif keyword == "search":
            domains = []
            for value in values:
                if value == ".":
                    continue
                if is_valid_search_domain(value):
                    domains.append(value)
                else:
                    configuration.rejected_search_count += 1
            configuration.search_domains = domains
        elif keyword == "domain":
            if values and is_valid_search_domain(values[0]):
                configuration.search_domains = [values[0]]
            else:
                configuration.rejected_search_count += 1

    return configuration


def _resolvectl_link_header(line: str) -> tuple[str, str, str]:
    """Return the index text, name and remaining servers of one Link line."""
    if not line.startswith("Link "):
        raise ParsingError("Unrecognized line in resolvectl output")
    index_text, separator, remainder = line[5:].partition(" (")
    name, closing, servers = remainder.partition("):")
    if not separator or not closing or not is_ascii_digits(index_text) or not name:
        raise ParsingError("Unrecognized line in resolvectl output")
    for character in name:
        if character in "()" or character.isspace():
            raise ParsingError("Unrecognized line in resolvectl output")
    return index_text, name, servers


def _resolvectl_servers(tokens: list[str]) -> tuple[list[str], int]:
    servers = []
    unsupported = 0
    for token in tokens:
        address = _nameserver_address(token)
        if address is None:
            # For example "1.1.1.1#dns.example" or "[2001:db8::1]:53".
            unsupported += 1
        else:
            servers.append(address)
    return servers, unsupported


def parse_resolvectl_dns(output: str) -> tuple[list[str], list[LinkDnsServers], int]:
    """Return (global servers, link servers, unsupported count) from `resolvectl dns`.

    Expected lines are "Global: <servers>" and "Link <index> (<name>): <servers>";
    a line may have no servers. Any other non-empty line, an invalid interface
    name or index, or a repeated link raises ParsingError. Server entries that
    are not a plain IP address (with an optional IPv6 scope) are counted as
    unsupported.
    """
    global_servers = []
    links = []
    unsupported = 0
    seen_indexes = set()

    for line in output.splitlines():
        if not line.strip():
            continue
        if line.startswith("Global:"):
            servers, skipped = _resolvectl_servers(line[len("Global:"):].split())
            global_servers.extend(servers)
            unsupported += skipped
            continue

        index_text, name, servers_text = _resolvectl_link_header(line)
        if len(index_text) > 10:
            raise ParsingError("Invalid interface index in resolvectl output")
        index = int(index_text)
        if index < 1 or index > 2**31 - 1 or index in seen_indexes:
            raise ParsingError("Invalid interface index in resolvectl output")
        try:
            validate_interface_name(name)
        except ValidationError:
            raise ParsingError("Invalid interface name in resolvectl output") from None
        seen_indexes.add(index)
        servers, skipped = _resolvectl_servers(servers_text.split())
        unsupported += skipped
        links.append(LinkDnsServers(interface_index=index, interface_name=name, servers=servers))

    return global_servers, links, unsupported
