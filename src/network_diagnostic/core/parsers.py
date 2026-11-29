"""Pure parsers for diagnostic command output.

Parsers never run commands, print, prompt or change external state. They
validate parsed values before building result models and raise ParsingError
when output is malformed, contradictory or implausible. A missing optional
measurement is returned as None, never as zero.
"""

import ipaddress
import json
import math
from typing import Callable, Optional

from network_diagnostic.core.exceptions import ParsingError, ValidationError
from network_diagnostic.core.models import (
    LOCAL_ADDRESS_FLAGS, DnsConfiguration, DnsLatencyResult, ExecutionStatus, InterfaceAddresses,
    InterfaceStatistics, InterfaceStatisticsReport, LinkDnsServers, TrafficCounters, is_valid_counter,
    is_valid_operational_state,
    ListeningSocket, LocalAddress, LocalIpConfiguration, NetworkInterface, PingResult, is_valid_scope_text,
    is_valid_search_domain,
)
from network_diagnostic.core.validation import (
    ASCII_DIGITS, has_only_characters, is_ascii_digits, validate_interface_name, validate_ipv4_address,
)


MAX_PORT = 65535
MAX_ROUTE_METRIC = 4294967295
# Bound numeric conversion work, including tokens padded with leading zeros.
MAX_COUNT_DIGITS = 128
MAX_DECIMAL_TOKEN_LENGTH = 1024
# Observed address and statistics output uses four container levels. Leave
# room for iproute2 extensions, but reject excessive nesting before decoding.
MAX_IP_JSON_DEPTH = 32
_ROUTE_KEYWORDS = ("via", "dev", "src", "metric")
# Ping prints loss rounded (%g in iputils, %.1f on macOS) or truncated to an
# integer (BusyBox). Any difference below one percentage point is rounding.
LOSS_TOLERANCE_PERCENT = 1.0

def _is_decimal_number(text: str) -> bool:
    whole, separator, fraction = text.partition(".")
    if not is_ascii_digits(whole):
        return False
    if separator and not is_ascii_digits(fraction):
        return False
    return True


def _is_dns_status(text: str) -> bool:
    if not text or text[0] not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        return False
    return has_only_characters(text, "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + ASCII_DIGITS)


def _parse_count(text: str, message: str = "Unable to parse packet statistics") -> int:
    if len(text) > MAX_COUNT_DIGITS or not is_ascii_digits(text):
        raise ParsingError(message)
    return int(text)


def _parse_non_negative_number(text: str, message: str) -> float:
    # Reject signs, exponents, NaN and infinity before float().
    if len(text) > MAX_DECIMAL_TOKEN_LENGTH or not _is_decimal_number(text):
        raise ParsingError(message)
    value = float(text)
    if not math.isfinite(value):
        raise ParsingError(message)
    return value


def _validated(validator: Callable[[str], None], value: str, description: str) -> str:
    try:
        validator(value)
    except ValidationError as error:
        raise ParsingError(f"Invalid {description}: {error}") from error
    return value


def parse_port(text: str) -> int:
    """Return a decimal port number in the range 0-65535."""
    if not isinstance(text, str) or not 1 <= len(text) <= 5 or not is_ascii_digits(text):
        raise ParsingError("Invalid port number")
    if int(text) > MAX_PORT:
        raise ParsingError("Invalid port number")
    return int(text)


def parse_ping_statistics(output: str, target: str) -> PingResult:
    """Return validated packet and RTT statistics from ping output."""
    lines = output.splitlines()
    # Hostnames cannot contain spaces, so a target such as "transmitted.example"
    # in the PING header is not mistaken for the summary line.
    summaries = []
    rtt_lines = []
    for line in lines:
        if "packets transmitted" in line:
            summaries.append(line)
        if line.startswith("rtt ") or line.startswith("round-trip "):
            rtt_lines.append(line)

    if not summaries:
        raise ParsingError("No packet statistics found")
    if len(summaries) > 1:
        raise ParsingError("Multiple packet statistics found")
    if len(rtt_lines) > 1:
        raise ParsingError("Multiple latency statistics found")

    sent = None
    received = None
    loss = None
    errors = None
    # Other fields, such as "+1 duplicates" and "time", are ignored.
    # Duplicate replies are reported separately and are not part of "received".
    for action in summaries[0].split(","):
        words = action.split()
        if "transmitted" in action:
            sent = _parse_count(words[0])
        elif "received" in action:
            received = _parse_count(words[0])
        elif "errors" in action:
            if not words[0].startswith("+"):
                raise ParsingError("Unable to parse packet statistics")
            errors = _parse_count(words[0][1:])
        elif "packet loss" in action:
            if not words[0].endswith("%"):
                raise ParsingError("Unable to parse packet statistics")
            loss = _parse_non_negative_number(words[0][:-1], "Unable to parse packet statistics")

    if sent is None or received is None or loss is None:
        raise ParsingError("Incomplete packet statistics")
    if sent == 0:
        raise ParsingError("Invalid packet statistics: no packets transmitted")
    if received > sent:
        raise ParsingError("Invalid packet statistics: more packets received than transmitted")
    if loss > 100:
        raise ParsingError("Invalid packet statistics: packet loss outside 0-100%")
    expected_loss = (sent - received) * 100 / sent
    if abs(loss - expected_loss) >= LOSS_TOLERANCE_PERCENT:
        raise ParsingError("Invalid packet statistics: packet loss does not match packet counts")

    report = PingResult(
        target=target, execution_status=ExecutionStatus.COMPLETED,
        packets_sent=sent, packets_received=received, packet_loss_percent=loss,
        reachable=received > 0, raw_output=output, icmp_errors=errors,
    )

    if not rtt_lines:
        # Complete loss without an RTT summary is a valid measurement.
        if received == 0:
            return report
        raise ParsingError("No latency data available")

    rtt_line = rtt_lines[0]
    if "=" not in rtt_line:
        raise ParsingError("Unable to parse latency statistics")
    values = rtt_line.split("=", 1)[1].replace(" ms", "").strip().split("/")
    if len(values) != 4:
        raise ParsingError("Unable to parse latency statistics")
    parsed_values = []
    for value in values:
        parsed_values.append(_parse_non_negative_number(value, "Unable to parse latency statistics"))
    minimum, average, maximum, deviation = parsed_values

    if received == 0:
        raise ParsingError("Invalid latency statistics: latency reported without received packets")
    if not minimum <= average <= maximum:
        raise ParsingError("Invalid latency statistics: expected min <= avg <= max")

    report.min_rtt_ms = minimum
    report.avg_rtt_ms = average
    report.max_rtt_ms = maximum
    report.mdev_ms = deviation
    return report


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
        answer_count = _parse_count(answer_text, "Invalid DNS answer count")

    latency = None
    time_text = _single_value("Query time:", output, "query time")
    if time_text is not None:
        time_text = time_text.strip()
        if not time_text.endswith("msec"):
            raise ParsingError("Invalid DNS query time")
        number_text = time_text[:-4].rstrip()
        latency = _parse_non_negative_number(number_text, "Invalid DNS query time")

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


def split_nmcli_fields(line: str) -> list[str]:
    """Split one `nmcli -t -e yes` line into fields, honoring backslash escapes."""
    fields = []
    characters = []
    escaped = False

    for character in line:
        if escaped:
            characters.append(character)
            escaped = False

        elif character == "\\":
            escaped = True

        elif character == ":":
            fields.append("".join(characters))
            characters = []

        else:
            characters.append(character)

    if escaped:
        characters.append("\\")

    fields.append("".join(characters))

    return fields


def parse_nmcli_output(lines: list[str]) -> list[NetworkInterface]:
    """Return interfaces from DEVICE,TYPE,STATE,CONNECTION lines.

    Empty lines are skipped. Any other line with a wrong field count or without
    a device or state raises ParsingError, so that a partial interface list is
    never reported as complete.
    """
    parsed = []

    for line in lines:
        if not line.strip():
            continue

        parts = split_nmcli_fields(line)

        if len(parts) != 4:
            raise ParsingError("Unrecognized line in nmcli output")

        device, interface_type, state, connection = parts

        if not device or not state:
            raise ParsingError("Unrecognized line in nmcli output")

        parsed.append(NetworkInterface(
            device=device, interface_type=interface_type,
            state=state, connection=connection,
        ))

    return parsed


def parse_nmcli_states(output: str) -> list[tuple[str, str]]:
    """Return (device, state) pairs from DEVICE,STATE lines.

    Empty lines are skipped. Any other malformed line raises ParsingError, so
    that unknown output is not reported as "no connected interface".
    """
    states = []

    for line in output.splitlines():
        if not line.strip():
            continue

        parts = split_nmcli_fields(line)

        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ParsingError("Unrecognized line in nmcli output")

        states.append((parts[0], parts[1]))

    return states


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
        _validated(validate_interface_name, scope, "socket address scope")

    if host == "*":
        return

    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ParsingError("Invalid socket address") from None
    else:
        _validated(validate_ipv4_address, host, "socket address")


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
            metric = _parse_count(text, "Invalid default route metric")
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
    return _validated(validate_ipv4_address, gateway, "default gateway")


def parse_default_interface(route_lines: list[str]) -> Optional[str]:
    """Return the validated interface name (`dev`) of the selected default route, or None."""
    interface = _default_route_value(route_lines, "dev")
    if interface is None:
        return None
    return _validated(validate_interface_name, interface, "default route interface")


def parse_default_source(route_lines: list[str]) -> Optional[str]:
    """Return the validated IPv4 source address (`src`) of the selected default route, or None."""
    source = _default_route_value(route_lines, "src")
    if source is None:
        return None
    return _validated(validate_ipv4_address, source, "default route source address")


def parse_interface_ipv4_address(output: str) -> Optional[str]:
    """Return the first validated IPv4 address from `ip -4 -o addr show` output, or None."""
    for line in output.splitlines():
        parts = line.split()

        if "inet" in parts:
            index = parts.index("inet")

            if index + 1 < len(parts):
                address = parts[index + 1].split("/")[0]
                return _validated(validate_ipv4_address, address, "interface address")

    return None


# `ip -j address show` families that are collected, with their IP version and
# largest prefix length.
_IP_JSON_FAMILIES = {"inet": (4, 32), "inet6": (6, 128)}


def _parse_ip_json_address(entry) -> Optional[LocalAddress]:
    """Return one validated address, or None when the entry is invalid.

    The caller has already checked that the family is "inet" or "inet6".
    """
    version, maximum_prefix = _IP_JSON_FAMILIES[entry["family"]]

    local = entry.get("local")
    # iproute2 never prints a scope id ("%name") in "local"; ipaddress would
    # accept any text after "%", so such a value is rejected here.
    if type(local) is not str or "%" in local:
        return None
    try:
        address = ipaddress.ip_address(local)
    except ValueError:
        return None
    if address.version != version:
        return None

    prefix_length = entry.get("prefixlen")
    # bool is a subclass of int, so the exact type is checked.
    if type(prefix_length) is not int or not 0 <= prefix_length <= maximum_prefix:
        return None

    scope = None
    if "scope" in entry:
        scope = entry["scope"]
        if not is_valid_scope_text(scope):
            return None

    flags = []
    for flag in LOCAL_ADDRESS_FLAGS:
        if entry.get(flag) is True:
            flags.append(flag)

    return LocalAddress(
        family=version, address=str(address), prefix_length=prefix_length,
        scope=scope, flags=tuple(flags),
    )


def _ip_json_identity(entry) -> Optional[tuple[int, str]]:
    """Return (ifindex, ifname) of an `ip -j` interface entry, or None when invalid."""
    if type(entry) is not dict:
        return None

    index = entry.get("ifindex")
    if type(index) is not int or index < 1 or index > 2**31 - 1:
        return None

    name = entry.get("ifname")
    if type(name) is not str:
        return None
    try:
        validate_interface_name(name)
    except ValidationError:
        return None
    return index, name


def _check_ip_json_depth(output: str, description: str) -> None:
    """Bound container nesting outside strings; json.loads validates syntax."""
    depth = 0
    in_string = False
    escaped = False
    for character in output:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in ("[", "{"):
            depth += 1
            if depth > MAX_IP_JSON_DEPTH:
                raise ParsingError(f"Invalid JSON in {description}: nesting limit exceeded")
        elif character in ("]", "}"):
            depth -= 1


def _load_ip_json_list(output: str, description: str) -> list:
    """Decode `ip -j` output whose top level must be a list."""
    _check_ip_json_depth(output, description)
    try:
        data = json.loads(output)
    except (ValueError, RecursionError):
        # Defensive fallback: decoder limits can vary between Python versions.
        raise ParsingError(f"Invalid JSON in {description}") from None
    if type(data) is not list:
        raise ParsingError(f"Unexpected JSON structure in {description}")
    return data


def _parse_ip_json_interface(entry) -> Optional[InterfaceAddresses]:
    """Return one interface with its addresses, or None when the entry is invalid."""
    identity = _ip_json_identity(entry)
    if identity is None:
        return None
    index, name = identity

    address_entries = entry.get("addr_info")
    # A missing list is not reported as "no addresses".
    if type(address_entries) is not list:
        return None

    interface = InterfaceAddresses(interface_index=index, interface_name=name)
    for address_entry in address_entries:
        if address_entry == {}:
            # Some iproute2 versions print empty objects for filtered entries;
            # an empty object holds no address and is not counted.
            continue
        if type(address_entry) is not dict or type(address_entry.get("family")) is not str:
            interface.rejected_address_count += 1
            continue
        if address_entry["family"] not in _IP_JSON_FAMILIES:
            interface.unrecognized_address_count += 1
            continue
        address = _parse_ip_json_address(address_entry)
        if address is None:
            interface.rejected_address_count += 1
        else:
            interface.addresses.append(address)
    return interface


def parse_ip_address_json(output: str) -> LocalIpConfiguration:
    """Return the interface addresses from `ip -j address show` output.

    Malformed JSON, or JSON whose top level is not a list, raises ParsingError.
    An invalid interface or address entry is not guessed or silently skipped:
    it is counted in rejected_interface_count or rejected_address_count and the
    other entries are kept. Address families other than IPv4 and IPv6 are
    counted in unrecognized_address_count. Unknown keys and empty objects are
    ignored, and link details such as MAC addresses are not collected. A
    duplicate interface index is rejected.
    """
    data = _load_ip_json_list(output, "ip address output")

    configuration = LocalIpConfiguration()
    seen_indexes = set()
    for entry in data:
        if entry == {}:
            # An empty object (see above) describes no interface.
            continue
        interface = _parse_ip_json_interface(entry)
        if interface is None or interface.interface_index in seen_indexes:
            configuration.rejected_interface_count += 1
            continue
        seen_indexes.add(interface.interface_index)
        configuration.interfaces.append(interface)
    return configuration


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


_COUNTER_NAMES = ("bytes", "packets", "errors", "dropped")


def _parse_traffic_counters(statistics: dict, name: str) -> tuple[Optional[TrafficCounters], int]:
    """Return the counters of one direction ("rx" or "tx") and the number of invalid fields.

    A missing direction is (None, 0). A direction that is not an object,
    including an explicit null, is invalid. A missing counter stays None; an
    invalid counter is None and counted. Other counters, such as multicast,
    are not collected.
    """
    if name not in statistics:
        return None, 0
    direction = statistics[name]
    if type(direction) is not dict:
        return None, 1

    values = {}
    invalid = 0
    for name in _COUNTER_NAMES:
        if name not in direction:
            continue
        value = direction[name]
        if is_valid_counter(value):
            values[name] = value
        else:
            invalid += 1
    counters = TrafficCounters(
        bytes=values.get("bytes"), packets=values.get("packets"),
        errors=values.get("errors"), dropped=values.get("dropped"),
    )
    return counters, invalid


def _parse_ip_link_entry(entry) -> Optional[InterfaceStatistics]:
    """Return the statistics of one interface, or None when its identity is invalid."""
    identity = _ip_json_identity(entry)
    if identity is None:
        return None
    index, name = identity
    item = InterfaceStatistics(interface_index=index, interface_name=name)

    if "mtu" in entry:
        mtu = entry["mtu"]
        if type(mtu) is int and 1 <= mtu <= 2**31 - 1:
            item.mtu = mtu
        else:
            item.invalid_field_count += 1

    if "operstate" in entry:
        state = entry["operstate"]
        # An unknown but well-formed state is kept as reported, never guessed.
        if is_valid_operational_state(state):
            item.operational_state = state
        else:
            item.invalid_field_count += 1

    if "flags" in entry:
        flags = entry["flags"]
        valid_flags = type(flags) is list
        if valid_flags:
            for flag in flags:
                if type(flag) is not str:
                    valid_flags = False
        if valid_flags:
            # In a valid list, a missing flag means the flag is not set.
            item.administrative_up = "UP" in flags
            item.lower_up = "LOWER_UP" in flags
        else:
            item.invalid_field_count += 1

    source = None
    if "stats64" in entry:
        source = "stats64"
    elif "stats" in entry:
        # 32-bit counters of older iproute2 versions; they can wrap around.
        source = "stats"

    if source is not None:
        statistics = entry[source]
        if type(statistics) is dict:
            item.statistics_source = source
            item.rx, invalid_rx = _parse_traffic_counters(statistics, "rx")
            item.tx, invalid_tx = _parse_traffic_counters(statistics, "tx")
            item.invalid_field_count += invalid_rx + invalid_tx
        else:
            # The preferred block is invalid; the other block is not used instead.
            item.invalid_field_count += 1
    return item


def parse_ip_link_statistics_json(output: str) -> InterfaceStatisticsReport:
    """Return link details and traffic counters from `ip -j -s link show` output.

    Malformed JSON, or JSON whose top level is not a list, raises ParsingError.
    An entry with an invalid index or name, or a duplicate index, is counted in
    rejected_interface_count. Inside a kept interface, a missing field stays
    None and an invalid field is None and counted in invalid_field_count.
    stats64 is preferred; stats is used only when stats64 is absent, and the
    two are never mixed. Empty objects and unknown keys are ignored; MAC
    addresses and other link details are not collected.
    """
    data = _load_ip_json_list(output, "ip link output")

    report = InterfaceStatisticsReport()
    seen_indexes = set()
    for entry in data:
        if entry == {}:
            continue
        item = _parse_ip_link_entry(entry)
        if item is None or item.interface_index in seen_indexes:
            report.rejected_interface_count += 1
            continue
        seen_indexes.add(item.interface_index)
        report.interfaces.append(item)
    return report
