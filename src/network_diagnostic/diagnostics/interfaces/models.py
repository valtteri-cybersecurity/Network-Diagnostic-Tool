"""Network interface, local address and interface statistics results."""

from dataclasses import dataclass, field
from typing import Optional

from network_diagnostic.common.validation import ASCII_DIGITS, has_only_characters

@dataclass
class NetworkInterface:
    device: Optional[str] = None
    interface_type: Optional[str] = None
    state: Optional[str] = None
    connection: Optional[str] = None


# Address flags that `ip -j address show` reports as boolean keys. Only these
# are collected. "dynamic" means the address has a limited lifetime; it does
# not prove that DHCP assigned it.
LOCAL_ADDRESS_FLAGS = (
    "dynamic", "temporary", "deprecated", "tentative", "dadfailed", "secondary",
    "noprefixroute", "mngtmpaddr",
)


@dataclass
class LocalAddress:
    """One address configured on a local interface (from `ip -j address show`)."""
    family: int = 4
    address: str = ""
    prefix_length: int = 0
    # Address scope such as "global", "link" or "host"; None when not reported.
    scope: Optional[str] = None
    # Reported flags from LOCAL_ADDRESS_FLAGS, in that order.
    flags: tuple[str, ...] = ()


@dataclass
class InterfaceAddresses:
    """The addresses of one interface; an empty list is an observation.

    rejected_address_count counts address entries that were invalid and are not
    in `addresses`. unrecognized_address_count counts entries of another address
    family than IPv4 or IPv6; they are skipped, which is not an error.
    """
    interface_index: int = 0
    interface_name: str = ""
    addresses: list[LocalAddress] = field(default_factory=list)
    rejected_address_count: int = 0
    unrecognized_address_count: int = 0


@dataclass
class LocalIpConfiguration:
    """Local interface addresses; rejected_interface_count counts invalid interface entries."""
    interfaces: list[InterfaceAddresses] = field(default_factory=list)
    rejected_interface_count: int = 0


# Interface statistics (phase 14C.6). Counters are unsigned 64-bit values.
MAX_COUNTER_VALUE = 2**64 - 1
STATISTICS_SOURCES = ("stats64", "stats")


def is_valid_operational_state(value: object) -> bool:
    """Accept an upper-case token such as UP, DOWN, UNKNOWN or LOWERLAYERDOWN."""
    if type(value) is not str or not 1 <= len(value) <= 32:
        return False
    uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if value[0] not in uppercase:
        return False
    return has_only_characters(value, uppercase + "_")


def is_valid_counter(value: object) -> bool:
    """Accept an exact int from 0 to 2**64 - 1 (bool is rejected)."""
    return type(value) is int and 0 <= value <= MAX_COUNTER_VALUE


@dataclass
class TrafficCounters:
    """Cumulative counters of one direction since the counters were last reset.

    None means that the counter was not reported or was invalid; 0 is a value.
    A single value does not show when traffic, errors or drops happened.
    """
    bytes: Optional[int] = None
    packets: Optional[int] = None
    errors: Optional[int] = None
    dropped: Optional[int] = None


@dataclass
class InterfaceStatistics:
    """Link details and traffic counters of one interface (`ip -j -s link show`).

    administrative_up and lower_up come from the flags list (UP, LOWER_UP);
    they are None when the flags were not reported. operational_state is the
    reported operstate (for example UP, DOWN or UNKNOWN), not a judgement.
    statistics_source is "stats64" (preferred) or "stats" (32-bit fallback
    that can wrap around), or None when no statistics were reported.
    invalid_field_count counts reported fields that were invalid and are None.
    """
    interface_index: int = 0
    interface_name: str = ""
    mtu: Optional[int] = None
    operational_state: Optional[str] = None
    administrative_up: Optional[bool] = None
    lower_up: Optional[bool] = None
    rx: Optional[TrafficCounters] = None
    tx: Optional[TrafficCounters] = None
    statistics_source: Optional[str] = None
    invalid_field_count: int = 0


@dataclass
class InterfaceStatisticsReport:
    """Statistics of all interfaces; rejected_interface_count counts invalid entries."""
    interfaces: list[InterfaceStatistics] = field(default_factory=list)
    rejected_interface_count: int = 0


def is_valid_scope_text(value: object) -> bool:
    if type(value) is not str or not 1 <= len(value) <= 32:
        return False
    return has_only_characters(value, "abcdefghijklmnopqrstuvwxyz" + ASCII_DIGITS)
