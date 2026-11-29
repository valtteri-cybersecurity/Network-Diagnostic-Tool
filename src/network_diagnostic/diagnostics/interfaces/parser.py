"""Parsers for nmcli and iproute2 JSON interface output."""

import ipaddress
import json
from typing import Optional

from network_diagnostic.common.exceptions import ParsingError, ValidationError
from network_diagnostic.common.validation import validate_interface_name
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LOCAL_ADDRESS_FLAGS,
    LocalAddress, LocalIpConfiguration, NetworkInterface, TrafficCounters, is_valid_counter,
    is_valid_operational_state, is_valid_scope_text,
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


# Observed address and statistics output uses four container levels. Leave
# room for iproute2 extensions, but reject excessive nesting before decoding.
MAX_IP_JSON_DEPTH = 32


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
