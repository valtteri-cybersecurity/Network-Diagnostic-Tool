from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import ipaddress
import math
from typing import Generic, Optional, TypeVar
from uuid import UUID

from network_diagnostic.core.exceptions import ValidationError
from network_diagnostic.core.validation import (
    ASCII_DIGITS, ASCII_LETTERS, has_only_characters, is_ascii_digits,
    is_valid_dns_target_structure, validate_interface_name, validate_ipv4_address,
)


@dataclass
class CommandResult:
    arguments: list[str]
    stdout: str
    stderr: str
    return_code: int
    duration_seconds: float


class ExecutionStatus(Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    # Not started because the shared time budget of a collection ran out.
    # Not a failed measurement.
    SKIPPED = "skipped"


class PacketLossStatus(Enum):
    UNAVAILABLE = "unavailable"
    NO_LOSS = "no_loss"
    PARTIAL_LOSS = "partial_loss"
    TOTAL_LOSS = "total_loss"
    INVALID = "invalid"


@dataclass
class PingResult:
    target: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    packets_sent: Optional[int] = None
    packets_received: Optional[int] = None
    packet_loss_percent: Optional[float] = None
    min_rtt_ms: Optional[float] = None
    avg_rtt_ms: Optional[float] = None
    max_rtt_ms: Optional[float] = None
    mdev_ms: Optional[float] = None
    reachable: Optional[bool] = None
    error: Optional[str] = None
    raw_output: str = ""
    packet_loss_status: PacketLossStatus = PacketLossStatus.UNAVAILABLE
    latency_analysis: Optional[str] = None
    rtt_range_analysis: Optional[str] = None
    # ICMP error messages such as "Destination Host Unreachable" (`+N errors`).
    # None means that ping did not report an error count.
    icmp_errors: Optional[int] = None
    # Controlled code (a COLLECTION_ISSUE_MESSAGES key) of a technical failure.
    # None for a completed measurement, including total packet loss.
    error_code: Optional[str] = None


@dataclass
class DnsQueryResult:
    hostname: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    resolved: Optional[bool] = None
    ip_address: Optional[str] = None
    error: Optional[str] = None
    error_code: Optional[str] = None


@dataclass
class DnsLatencyResult:
    hostname: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    dns_status: Optional[str] = None
    resolved: Optional[bool] = None
    dns_latency_ms: Optional[float] = None
    answer_count: Optional[int] = None
    error: Optional[str] = None
    # Filled by the service layer only when a latency was measured.
    latency_analysis: Optional["LatencyAnalysis"] = None
    error_code: Optional[str] = None


@dataclass
class AddressFamilyResult:
    """The address lookup of one IP version (4 or 6), independent of the other.

    A COMPLETED lookup has an address list, which may be empty: an empty list
    is an observation, not a failure. A FAILED, TIMEOUT or SKIPPED (not started
    because the time budget ran out) lookup has addresses=None, a controlled
    error_code and optional legacy error text.
    """
    family: int = 4
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    addresses: Optional[list[str]] = None
    error_code: Optional[str] = None
    error: Optional[str] = None


@dataclass
class DnsAddressResult:
    """IPv4 and IPv6 addresses of one hostname.

    ipv4 and ipv6 hold the independent family results; None means that the
    family was not looked up (for example, a result built by older code).
    The legacy address lists contain the addresses of the completed families.
    execution_status is COMPLETED only when every looked-up family completed.
    """
    hostname: str = ""
    execution_status: ExecutionStatus = ExecutionStatus.FAILED
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    error: Optional[str] = None
    error_code: Optional[str] = None
    ipv4: Optional[AddressFamilyResult] = None
    ipv6: Optional[AddressFamilyResult] = None


@dataclass
class ListeningSocket:
    protocol: Optional[str] = None
    state: Optional[str] = None
    local_address: Optional[str] = None
    local_port: Optional[str] = None
    peer_address: Optional[str] = None
    peer_port: Optional[str] = None


@dataclass
class SocketCounts:
    tcp_count: int = 0
    udp_count: int = 0


@dataclass
class ServiceInfo:
    protocol: Optional[str] = None
    local_address: Optional[str] = None
    port: Optional[int] = None
    service_name: Optional[str] = None


@dataclass
class NetworkInterface:
    device: Optional[str] = None
    interface_type: Optional[str] = None
    state: Optional[str] = None
    connection: Optional[str] = None


@dataclass
class LatencyAnalysis:
    latency_ms: float
    status: str


@dataclass
class ListeningPortReport:
    """Listening TCP and unconnected UDP sockets from one `ss` run."""
    sockets: list[ListeningSocket] = field(default_factory=list)
    counts: SocketCounts = field(default_factory=SocketCounts)
    services: list[ServiceInfo] = field(default_factory=list)


@dataclass
class RoutingSnapshot:
    """Hostname and default-route details with errors of the parts that failed.

    `routes` is None when the routing table could not be read and an empty list
    when it has no routes. `errors` maps a field name to its error message; a
    field with an error, or one depending on an unavailable routing table, is None.
    `error_codes` maps the same field names to controlled error codes.
    """
    hostname: Optional[str] = None
    interface: Optional[str] = None
    ip_address: Optional[str] = None
    gateway: Optional[str] = None
    routes: Optional[list[str]] = None
    errors: dict[str, str] = field(default_factory=dict)
    error_codes: dict[str, str] = field(default_factory=dict)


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


# resolv.conf (phase 14C.5). The program reads only RESOLV_CONF_PATH; when it
# is a symbolic link, only these well-known resolver files are accepted.
RESOLV_CONF_PATH = "/etc/resolv.conf"
RESOLV_CONF_LINK_TARGETS = (
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/usr/lib/systemd/resolv.conf",
    "/lib/systemd/resolv.conf",
    "/run/NetworkManager/resolv.conf",
    "/run/NetworkManager/no-stub-resolv.conf",
    "/run/resolvconf/resolv.conf",
    "/run/netconfig/resolv.conf",
    "/run/connman/resolv.conf",
)
RESOLV_CONF_SOURCES = (RESOLV_CONF_PATH,) + RESOLV_CONF_LINK_TARGETS
# Files written by systemd-resolved. Only then is `resolvectl dns` asked; the
# file alone does not prove that systemd-resolved is running.
SYSTEMD_RESOLVED_FILES = (
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/usr/lib/systemd/resolv.conf",
    "/lib/systemd/resolv.conf",
)


def is_valid_search_domain(value: object) -> bool:
    """Accept a resolver search domain: dot-separated labels, optional final dot.

    Labels may contain letters, digits, "-" and "_" (used by internal
    domains), 1–63 characters each, at most 253 characters in total. This is
    not the host validator: a search domain is a configuration value.
    """
    if type(value) is not str or not 0 < len(value) <= 254:
        return False
    name = value
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253:
        return False
    for label in name.split("."):
        if not 1 <= len(label) <= 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not has_only_characters(label, ASCII_LETTERS + ASCII_DIGITS + "_-"):
            return False
    return True


@dataclass
class LinkDnsServers:
    """DNS servers that systemd-resolved reports for one interface."""
    interface_index: int = 0
    interface_name: str = ""
    servers: list[str] = field(default_factory=list)


@dataclass
class DnsConfiguration:
    """Local DNS configuration: resolv.conf and, optionally, systemd-resolved servers.

    resolv_conf_source is the file that was read (RESOLV_CONF_SOURCES).
    nameservers keeps the file order (glibc uses at most the first three).
    search_domains is the effective search list ("search" and "domain"
    replace each other; the last one wins). Invalid entries are counted in
    rejected_nameserver_count and rejected_search_count.

    global_servers and link_servers come from `resolvectl dns`. They are None
    when it was not asked (resolv.conf is not a systemd-resolved file) or
    failed. They show what systemd-resolved reports, not which server a single
    query uses. unsupported_server_count counts server entries with syntax that
    is not supported (for example a port or a "#name" suffix).

    resolv_conf_error_code and resolver_servers_error_code hold the controlled
    error codes of the failed parts; the snapshot copies them into issues.
    """
    resolv_conf_source: Optional[str] = None
    nameservers: Optional[list[str]] = None
    search_domains: Optional[list[str]] = None
    rejected_nameserver_count: int = 0
    rejected_search_count: int = 0
    global_servers: Optional[list[str]] = None
    link_servers: Optional[list[LinkDnsServers]] = None
    unsupported_server_count: int = 0
    resolv_conf_error_code: Optional[str] = None
    resolver_servers_error_code: Optional[str] = None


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


def is_valid_system_text(value: object) -> bool:
    """Accept bounded, printable observations from local system sources."""
    return (
        type(value) is str
        and 0 < len(value) <= 1024
        and value.isprintable()
        and bool(value.strip())
        and "\ufffd" not in value
    )


def is_valid_distribution_id(value: object) -> bool:
    """Check an os-release ID or an ID_LIKE entry."""
    if not is_valid_system_text(value):
        return False
    return has_only_characters(value, "abcdefghijklmnopqrstuvwxyz" + ASCII_DIGITS + "._-")


@dataclass(frozen=True)
class SystemInfoIssue:
    """A controlled field or source name and an error code."""

    field: str
    code: str


@dataclass(frozen=True)
class SystemInfo:
    """Observations about the running Linux environment, without raw source data.

    None means information is unavailable. An issue distinguishes a failed
    source or invalid value from an optional field the source did not report.
    """

    operating_system: str | None = None
    distribution_name: str | None = None
    distribution_id: str | None = None
    distribution_version: str | None = None
    distribution_version_id: str | None = None
    distribution_codename: str | None = None
    distribution_id_like: tuple[str, ...] | None = None
    kernel_release: str | None = None
    kernel_version: str | None = None
    architecture: str | None = None
    hostname: str | None = None
    python_version: str | None = None
    issues: tuple[SystemInfoIssue, ...] = ()

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Reject invalid observations or uncontrolled source diagnostics."""
        text_values = {
            "operating_system": self.operating_system,
            "distribution_name": self.distribution_name,
            "distribution_id": self.distribution_id,
            "distribution_version": self.distribution_version,
            "distribution_version_id": self.distribution_version_id,
            "distribution_codename": self.distribution_codename,
            "kernel_release": self.kernel_release,
            "kernel_version": self.kernel_version,
            "architecture": self.architecture,
            "hostname": self.hostname,
            "python_version": self.python_version,
        }
        for value in text_values.values():
            if value is not None and not is_valid_system_text(value):
                raise ValueError("system observations must be bounded printable text")
        if self.distribution_id is not None and not is_valid_distribution_id(self.distribution_id):
            raise ValueError("distribution_id must be an os-release identifier")

        identifiers = self.distribution_id_like
        if identifiers is not None:
            if type(identifiers) is not tuple or not identifiers:
                raise ValueError("distribution_id_like must be a non-empty tuple of identifiers")
            for identifier in identifiers:
                if not is_valid_distribution_id(identifier):
                    raise ValueError("distribution_id_like must be a non-empty tuple of identifiers")

        if type(self.issues) is not tuple:
            raise ValueError("system information issues must be a tuple")
        source_codes = {
            "uname": ("read_failed",),
            "system": ("unsupported_platform", "time_budget_exhausted"),
            "os_release": (
                "source_missing", "permission_denied", "read_failed",
                "invalid_encoding", "invalid_format", "size_limit", "unsafe_file",
            ),
        }
        text_values["distribution_id_like"] = identifiers
        for issue in self.issues:
            if type(issue) is not SystemInfoIssue or type(issue.field) is not str or type(issue.code) is not str:
                raise ValueError("system information issues require a controlled field and code")
            if issue.field in text_values:
                if issue.code != "invalid_value" or text_values[issue.field] is not None:
                    raise ValueError("field issues must describe invalid observations")
            elif issue.code not in source_codes.get(issue.field, ()):
                raise ValueError("unknown system information issue")


class CollectionStatus(Enum):
    """Collection availability, independent of the observed network condition."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    NOT_COLLECTED = "not_collected"


COLLECTION_ISSUE_MESSAGES = {
    "not_requested": "Diagnostic operation was not requested.",
    "unsupported_platform": "Diagnostic operation is supported only on Linux.",
    "command_unavailable": "Required diagnostic command is unavailable.",
    "command_timeout": "Diagnostic command timed out.",
    "command_failed": "Diagnostic command failed.",
    "parsing_failed": "Diagnostic output could not be parsed.",
    "measurement_failed": "Diagnostic measurement did not complete.",
    "dependency_unavailable": "A required observation is unavailable.",
    "invalid_result": "Diagnostic operation returned invalid data.",
    # Structured codes (phase 14C.2). Schema 1 exports map them to the codes above.
    "command_not_found": "Required diagnostic command was not found.",
    "command_untrusted": "Diagnostic command is not in a trusted location.",
    "command_permission_denied": "Permission to run the diagnostic command was denied.",
    "command_start_failed": "Diagnostic command could not be started.",
    "command_incomplete_output": "Diagnostic command output was incomplete.",
    "command_output_limit_exceeded": "Diagnostic command output exceeded the size limit.",
    "command_execution_failed": "Diagnostic command failed.",
    "dns_no_response": "No DNS server replied.",
    "unsupported_operation": "Diagnostic operation is not supported.",
    # Local file codes (phase 14C.5).
    "file_missing": "Required configuration file is missing.",
    "file_permission_denied": "Permission to read the configuration file was denied.",
    "file_unsafe": "Configuration file is not a regular file in an accepted location.",
    "file_too_large": "Configuration file exceeded the size limit.",
    "file_invalid_encoding": "Configuration file is not valid UTF-8.",
    "file_read_failed": "Configuration file could not be read.",
    # Time budget codes (phase 14C.3).
    "time_budget_exhausted": "Diagnostic operation was not started because the time budget ran out.",
    "time_budget_interrupted": "Diagnostic command was stopped because the time budget ran out.",
}

# These labels identify data sources, never executable commands or callbacks.
COLLECTION_SOURCES = {
    "routing": "linux_routing",
    "interfaces": "network_manager",
    "listening_sockets": "socket_table",
    "ping": "icmp_echo",
    "dns.query": "system_resolver",
    "dns.latency": "dns_response",
    "dns.addresses": "system_resolver",
    "local_addresses": "ip_address_table",
    "dns_configuration": "resolver_configuration",
    "interface_statistics": "ip_link_statistics",
}
_PING_TARGETS = ("localhost", "gateway", "internet", "google.com")
_ROUTING_FIELDS = ("hostname", "interface", "ip_address", "gateway", "routes")
# Issue fields of the dns.addresses operation: the IP version that failed.
ADDRESS_FAMILY_FIELDS = ("ipv4", "ipv6")
# Issue fields of the local_addresses operation: which kind of entry was rejected.
LOCAL_ADDRESS_FIELDS = ("interfaces", "addresses")
# Issue fields of the dns_configuration operation.
DNS_CONFIGURATION_FIELDS = ("nameservers", "search_domains", "resolver_servers")
# Issue fields of the interface_statistics operation: rejected interfaces, or
# invalid fields inside kept interfaces.
INTERFACE_STATISTICS_FIELDS = ("interfaces", "fields")

# Issue codes grouped by the status that a failure with only that code has.
TIMEOUT_ISSUE_CODES = ("command_timeout", "time_budget_interrupted")
# Not started because the time budget ran out: NOT_COLLECTED on its own, or
# the cause of a part that was not started next to parts that were attempted.
SKIPPED_ISSUE_CODES = ("time_budget_exhausted",)
UNAVAILABLE_ISSUE_CODES = (
    "command_unavailable", "command_not_found", "command_untrusted", "dependency_unavailable",
    "file_missing",
)
FAILURE_ISSUE_CODES = (
    "command_failed", "parsing_failed", "measurement_failed", "invalid_result",
    "command_permission_denied", "command_start_failed", "command_incomplete_output",
    "command_output_limit_exceeded", "command_execution_failed", "dns_no_response",
    "file_permission_denied", "file_unsafe", "file_too_large", "file_invalid_encoding", "file_read_failed",
)
# A PARTIAL or FAILED result may combine causes of different kinds, for
# example one address family that timed out and one that failed.
_ANY_FAILURE_CODES = FAILURE_ISSUE_CODES + TIMEOUT_ISSUE_CODES + UNAVAILABLE_ISSUE_CODES + SKIPPED_ISSUE_CODES
_STATUS_ISSUE_CODES = {
    CollectionStatus.COMPLETED: (),
    CollectionStatus.PARTIAL: _ANY_FAILURE_CODES,
    CollectionStatus.FAILED: _ANY_FAILURE_CODES,
    CollectionStatus.TIMEOUT: TIMEOUT_ISSUE_CODES + SKIPPED_ISSUE_CODES,
    CollectionStatus.UNAVAILABLE: UNAVAILABLE_ISSUE_CODES + SKIPPED_ISSUE_CODES,
    # unsupported_operation is a legacy ping result code only; the snapshot
    # validates its targets before collection and never records it.
    CollectionStatus.UNSUPPORTED: ("unsupported_platform",),
    # not_requested: the caller did not ask for it; time_budget_exhausted: it
    # was requested, but the time budget ran out before it started.
    CollectionStatus.NOT_COLLECTED: ("not_requested", "time_budget_exhausted"),
}
# Largest accepted snapshot time budget in seconds (phase 14C.3). The default
# request has a theoretical worst case of about 200 s of command timeouts plus
# cleanup; 600 s leaves room for that and bounds an interactive collection.
MAX_SNAPSHOT_TIME_BUDGET_SECONDS = 600
_T = TypeVar("_T")


def is_valid_time_budget(value: object) -> bool:
    """Accept an int or float that is finite, above 0 and at most the maximum.

    Only exact int and float values are accepted, so booleans and numeric
    subclasses (which the export would reject) are refused. Comparing before
    any float conversion also rejects NaN, infinities and very large integers.
    """
    if type(value) not in (int, float):
        return False
    return 0 < value <= MAX_SNAPSHOT_TIME_BUDGET_SECONDS


def _validate_utc(value: datetime) -> None:
    # Only datetime.timezone.utc: a zero offset alone also matches zones such as
    # Europe/London in winter, which are not UTC.
    if type(value) is not datetime or value.tzinfo is not timezone.utc:
        raise ValueError("timestamps must be timezone-aware UTC datetimes")


def _validate_duration(value: float) -> None:
    if type(value) not in (int, float):
        raise ValueError("duration must be a finite non-negative number")
    try:
        valid = math.isfinite(value) and value >= 0
        if type(value) is int and value > _MAX_SAFE_INTEGER:
            valid = False
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError("duration must be a finite non-negative number")


# C0 controls, DEL and C1 controls. Observed strings are rejected, never cleaned.
_MAX_PORT = 65535
# Largest integer that JSON consumers (JavaScript) represent exactly.
_MAX_SAFE_INTEGER = 2**53 - 1
_MAX_DNS_ANSWER_COUNT = 65535  # DNS ANCOUNT is a 16-bit field.
_ROUTING_REQUIRED_NONE = "issue field must be unavailable in the routing value"


def _fail(message: str):
    raise ValueError(message)


def _text(value, *, optional=True, single_token=False) -> None:
    """Accept an exact str without control characters; None only if optional."""
    if value is None and optional:
        return
    if type(value) is not str:
        _fail("observation text must be a string without control characters")
    for character in value:
        number = ord(character)
        if number <= 31 or 127 <= number <= 159:
            _fail("observation text must be a string without control characters")
    if single_token and (not value or value.split() != [value]):
        _fail("observation token must be non-empty and contain no whitespace")


def _free_text(value) -> None:
    """Type-only check for legacy free text that is never exported."""
    if value is not None and type(value) is not str:
        _fail("legacy text field must be a string or None")


def _number(value, maximum=None) -> None:
    """None, or an exact int/float (not bool) that is finite and >= 0."""
    if value is None:
        return
    if type(value) not in (int, float):
        _fail("measurement must be a number")
    try:
        valid = math.isfinite(value) and value >= 0 and (maximum is None or value <= maximum)
        if type(value) is int and value > _MAX_SAFE_INTEGER:
            valid = False
    except OverflowError:
        valid = False
    if not valid:
        _fail("measurement must be finite, non-negative and within its range")


def _count(value, maximum=None) -> None:
    if value is None:
        return
    if type(value) is not int or value < 0 or value > _MAX_SAFE_INTEGER or (maximum is not None and value > maximum):
        _fail("count must be a non-negative integer within its range")


def _flag(value) -> None:
    if value is not None and type(value) is not bool:
        _fail("flag must be a bool or None")


def _enum(value, enum_type) -> None:
    if type(value) is not enum_type:
        _fail("status must be the expected enum type")


def _ip_text(value, version=None) -> None:
    """None, or an IP address string; optionally of one IP version."""
    if value is None:
        return
    _text(value)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        _fail("invalid IP address")
    if version is not None and address.version != version:
        _fail("IP address has the wrong version")
    if "%" in value:
        # Same scope rule as socket addresses: a conservative interface name.
        _routing_interface(value.split("%", 1)[1])


def _routing_address(value) -> None:
    if value is None:
        return
    _text(value)
    try:
        validate_ipv4_address(value)
    except ValidationError:
        _fail("invalid IPv4 address")


def _routing_interface(value) -> None:
    if value is None:
        return
    _text(value)
    try:
        validate_interface_name(value)
    except ValidationError:
        _fail("invalid interface name")


def _port_text(value) -> None:
    if value is None:
        return
    _text(value)
    if value == "*":
        return
    if not 1 <= len(value) <= 5 or not is_ascii_digits(value) or int(value) > _MAX_PORT:
        _fail("port must be * or 0-65535")


def _socket_address(value) -> None:
    """Mirror parse_ss_output: *, IPv4 or bracketed IPv6, optional %scope."""
    if value is None:
        return
    _text(value, single_token=True)
    host, scope = value, None
    if host.startswith("["):
        closing = host.find("]")
        if closing == -1 or (host[closing + 1:] and not host[closing + 1:].startswith("%")):
            _fail("invalid socket address")
        if host[closing + 1:]:
            scope = host[closing + 2:]
        host = host[1:closing]
    if "%" in host:
        if scope is not None:
            _fail("invalid socket address")
        host, scope = host.split("%", 1)
    if scope is not None:
        _routing_interface(scope)
    try:
        if host == "*":
            return
        if ":" in host:
            ipaddress.IPv6Address(host)
        else:
            validate_ipv4_address(host)
    except (ValueError, ValidationError):
        _fail("invalid socket address")


def _error_code(value) -> None:
    """None, or a controlled failure code."""
    if value is not None and (type(value) is not str or value not in _ANY_FAILURE_CODES + ("unsupported_operation",)):
        _fail("error_code must be a controlled failure code")


def _validate_error_codes(error_codes, field_names) -> None:
    if type(error_codes) is not dict:
        _fail("error_codes must be a dict")
    for key, code in error_codes.items():
        if type(key) is not str or key not in field_names:
            _fail("error_codes must map known field names to codes")
        if code is None:
            _fail("error_codes must map known field names to codes")
        _error_code(code)


def _validate_routing_value(value, status, issues) -> None:
    if type(value) is not RoutingSnapshot:
        _fail("routing value must be a RoutingSnapshot")
    _text(value.hostname)
    _routing_interface(value.interface)
    _routing_address(value.ip_address)
    _routing_address(value.gateway)
    if value.routes is not None:
        if type(value.routes) is not list:
            _fail("routes must be a list of strings")
        for line in value.routes:
            if type(line) is not str:
                _fail("routes must be a list of strings")
    if type(value.errors) is not dict:
        _fail("routing errors must map routing field names to strings")
    for key, message in value.errors.items():
        if type(key) is not str or key not in _ROUTING_FIELDS or type(message) is not str:
            _fail("routing errors must map routing field names to strings")
    _validate_error_codes(value.error_codes, _ROUTING_FIELDS)
    if status is CollectionStatus.COMPLETED and (value.errors or value.error_codes):
        _fail("completed routing value must have no errors")
    if status is CollectionStatus.PARTIAL:
        for issue in issues:
            if _routing_field_value(value, issue.field) is not None:
                _fail(_ROUTING_REQUIRED_NONE)


def _routing_field_value(value, field):
    """Return one routing observation; CollectionResult has already limited field to _ROUTING_FIELDS."""
    if field == "hostname":
        return value.hostname
    if field == "interface":
        return value.interface
    if field == "ip_address":
        return value.ip_address
    if field == "gateway":
        return value.gateway
    return value.routes


def _validate_interfaces_value(value) -> None:
    if type(value) is not list:
        _fail("interfaces value must be a list")
    for item in value:
        if type(item) is not NetworkInterface:
            _fail("interfaces list must hold NetworkInterface objects")
        for text in (item.device, item.interface_type, item.state, item.connection):
            _text(text)


def _validate_sockets_value(value) -> None:
    if type(value) is not list:
        _fail("sockets value must be a list")
    for item in value:
        if type(item) is not ListeningSocket:
            _fail("sockets list must hold ListeningSocket objects")
        for token in (item.protocol, item.state):
            if token is not None:
                _text(token, single_token=True)
        _socket_address(item.local_address)
        _socket_address(item.peer_address)
        _port_text(item.local_port)
        _port_text(item.peer_port)


def _validate_local_address(item) -> None:
    if type(item) is not LocalAddress:
        _fail("interface addresses must be LocalAddress objects")
    if type(item.family) is not int or item.family not in (4, 6):
        _fail("local address family must be 4 or 6")
    if item.address is None:
        _fail("local address is required")
    _ip_text(item.address, item.family)
    maximum = 32
    if item.family == 6:
        maximum = 128
    if type(item.prefix_length) is not int or not 0 <= item.prefix_length <= maximum:
        _fail("prefix length is outside the range of the address family")
    if item.scope is not None and not is_valid_scope_text(item.scope):
        _fail("invalid address scope")
    if type(item.flags) is not tuple:
        _fail("address flags must be a tuple")
    for flag in item.flags:
        if flag not in LOCAL_ADDRESS_FLAGS:
            _fail("unknown address flag")
    if len(set(item.flags)) != len(item.flags):
        _fail("duplicate address flag")


def _validate_local_addresses_value(value, status, issues) -> None:
    if type(value) is not LocalIpConfiguration:
        _fail("local_addresses value must be a LocalIpConfiguration")
    if type(value.interfaces) is not list:
        _fail("local interfaces must be a list")
    _count(value.rejected_interface_count)
    if value.rejected_interface_count is None:
        _fail("rejected_interface_count is required")

    rejected_addresses = 0
    seen_indexes = set()
    for interface in value.interfaces:
        if type(interface) is not InterfaceAddresses:
            _fail("local interfaces must be InterfaceAddresses objects")
        if type(interface.interface_index) is not int or interface.interface_index < 1:
            _fail("interface index must be a positive integer")
        if interface.interface_index > _MAX_SAFE_INTEGER:
            _fail("interface index is too large")
        if interface.interface_index in seen_indexes:
            _fail("interface indexes must be unique")
        seen_indexes.add(interface.interface_index)
        if interface.interface_name is None:
            _fail("interface name is required")
        _routing_interface(interface.interface_name)
        if type(interface.addresses) is not list:
            _fail("interface addresses must be a list")
        for item in interface.addresses:
            _validate_local_address(item)
        for counter in (interface.rejected_address_count, interface.unrecognized_address_count):
            if counter is None:
                _fail("address counters are required")
            _count(counter)
        rejected_addresses += interface.rejected_address_count

    # Rejected entries make the result PARTIAL, identified by the issue field.
    expected_fields = []
    if value.rejected_interface_count > 0:
        expected_fields.append("interfaces")
    if rejected_addresses > 0:
        expected_fields.append("addresses")
    issue_fields = []
    for issue in issues:
        issue_fields.append(issue.field)
    if status is CollectionStatus.COMPLETED and expected_fields:
        _fail("a completed local address result has no rejected entries")
    if status is CollectionStatus.PARTIAL:
        if not value.interfaces:
            _fail("a partial local address result keeps at least one valid interface")
        if sorted(issue_fields) != sorted(expected_fields):
            _fail("partial local address issues must match the rejected entries")
        for issue in issues:
            if issue.code != "parsing_failed":
                _fail("rejected local address entries are parsing failures")


def _validate_server_list(servers) -> None:
    if type(servers) is not list:
        _fail("DNS server lists must be lists")
    for server in servers:
        if server is None:
            _fail("DNS server lists must not contain None")
        _ip_text(server)


def _validate_dns_configuration_value(value, status, issues) -> None:
    """A collected value always has the resolv.conf part; resolver servers are optional."""
    if type(value) is not DnsConfiguration:
        _fail("dns_configuration value must be a DnsConfiguration")
    if type(value.resolv_conf_source) is not str or value.resolv_conf_source not in RESOLV_CONF_SOURCES:
        _fail("resolv_conf_source must be an accepted resolv.conf path")
    _validate_server_list(value.nameservers)
    if type(value.search_domains) is not list:
        _fail("search domains must be a list")
    for domain in value.search_domains:
        if not is_valid_search_domain(domain):
            _fail("invalid search domain")
    for counter in (value.rejected_nameserver_count, value.rejected_search_count, value.unsupported_server_count):
        if counter is None:
            _fail("DNS configuration counters are required")
        _count(counter)
    if value.resolv_conf_error_code is not None or value.resolver_servers_error_code is not None:
        _fail("collected DNS configuration values keep error codes only in issues")

    if (value.global_servers is None) != (value.link_servers is None):
        _fail("global and link servers are both present or both absent")
    resolver_asked = value.resolv_conf_source in SYSTEMD_RESOLVED_FILES
    if value.global_servers is not None:
        if not resolver_asked:
            _fail("resolver servers exist only for systemd-resolved files")
        _validate_server_list(value.global_servers)
        if type(value.link_servers) is not list:
            _fail("link servers must be a list")
        seen_indexes = set()
        for link in value.link_servers:
            if type(link) is not LinkDnsServers:
                _fail("link servers must be LinkDnsServers objects")
            if type(link.interface_index) is not int or not 1 <= link.interface_index <= _MAX_SAFE_INTEGER:
                _fail("link interface index must be a positive integer")
            if link.interface_index in seen_indexes:
                _fail("link interface indexes must be unique")
            seen_indexes.add(link.interface_index)
            if link.interface_name is None:
                _fail("link interface name is required")
            _routing_interface(link.interface_name)
            _validate_server_list(link.servers)
    elif value.unsupported_server_count:
        _fail("unsupported servers are counted only when servers were collected")

    expected_fields = []
    if value.rejected_nameserver_count > 0:
        expected_fields.append("nameservers")
    if value.rejected_search_count > 0:
        expected_fields.append("search_domains")
    if resolver_asked and (value.global_servers is None or value.unsupported_server_count > 0):
        expected_fields.append("resolver_servers")
    issue_fields = []
    for issue in issues:
        issue_fields.append(issue.field)
        if issue.field in ("nameservers", "search_domains") and issue.code != "parsing_failed":
            _fail("rejected resolv.conf entries are parsing failures")
    if status is CollectionStatus.COMPLETED and expected_fields:
        _fail("a completed DNS configuration has no failed or rejected parts")
    if status is CollectionStatus.PARTIAL and sorted(issue_fields) != sorted(expected_fields):
        _fail("partial DNS configuration issues must match the failed or rejected parts")


def _validate_traffic_counters(counters) -> None:
    if counters is None:
        return
    if type(counters) is not TrafficCounters:
        _fail("traffic counters must be TrafficCounters objects")
    for value in (counters.bytes, counters.packets, counters.errors, counters.dropped):
        if value is not None and not is_valid_counter(value):
            _fail("traffic counters must be integers from 0 to 2**64 - 1")


def _validate_interface_statistics_value(value, status, issues) -> None:
    if type(value) is not InterfaceStatisticsReport:
        _fail("interface_statistics value must be an InterfaceStatisticsReport")
    if type(value.interfaces) is not list:
        _fail("interface statistics must be a list")
    if value.rejected_interface_count is None:
        _fail("rejected_interface_count is required")
    _count(value.rejected_interface_count)

    invalid_fields = 0
    seen_indexes = set()
    for item in value.interfaces:
        if type(item) is not InterfaceStatistics:
            _fail("interface statistics must be InterfaceStatistics objects")
        if type(item.interface_index) is not int or not 1 <= item.interface_index <= _MAX_SAFE_INTEGER:
            _fail("interface index must be a positive integer")
        if item.interface_index in seen_indexes:
            _fail("interface indexes must be unique")
        seen_indexes.add(item.interface_index)
        if item.interface_name is None:
            _fail("interface name is required")
        _routing_interface(item.interface_name)
        if item.mtu is not None and (type(item.mtu) is not int or not 1 <= item.mtu <= 2**31 - 1):
            _fail("MTU must be a positive integer")
        if item.operational_state is not None and not is_valid_operational_state(item.operational_state):
            _fail("invalid operational state")
        _flag(item.administrative_up)
        _flag(item.lower_up)
        if (item.administrative_up is None) != (item.lower_up is None):
            _fail("administrative_up and lower_up come from one flags list")
        if item.statistics_source is not None and item.statistics_source not in STATISTICS_SOURCES:
            _fail("statistics_source must be stats64 or stats")
        if item.statistics_source is None and (item.rx is not None or item.tx is not None):
            _fail("counters require a statistics source")
        _validate_traffic_counters(item.rx)
        _validate_traffic_counters(item.tx)
        if item.invalid_field_count is None:
            _fail("invalid_field_count is required")
        _count(item.invalid_field_count)
        invalid_fields += item.invalid_field_count

    expected_fields = []
    if value.rejected_interface_count > 0:
        expected_fields.append("interfaces")
    if invalid_fields > 0:
        expected_fields.append("fields")
    issue_fields = []
    for issue in issues:
        issue_fields.append(issue.field)
    if status is CollectionStatus.COMPLETED and expected_fields:
        _fail("a completed interface statistics result has no rejected or invalid entries")
    if status is CollectionStatus.PARTIAL:
        if not value.interfaces:
            _fail("a partial interface statistics result keeps at least one interface")
        if sorted(issue_fields) != sorted(expected_fields):
            _fail("partial interface statistics issues must match the rejected or invalid entries")
        for issue in issues:
            if issue.code != "parsing_failed":
                _fail("rejected or invalid statistics entries are parsing failures")


def _validate_ping_value(value, target) -> None:
    if type(value) is not PingResult:
        _fail("ping value must be a PingResult")
    if value.execution_status is not ExecutionStatus.COMPLETED:
        _fail("collected value must have a completed execution status")
    if type(value.target) is not str or value.target != target:
        _fail("ping value target must match the envelope target")
    _count(value.packets_sent)
    _count(value.packets_received)
    _count(value.icmp_errors)
    if (
        value.packets_sent is not None and value.packets_received is not None
        and value.packets_received > value.packets_sent
    ):
        _fail("packets_received must not exceed packets_sent")
    _number(value.packet_loss_percent, 100)
    for rtt in (value.min_rtt_ms, value.avg_rtt_ms, value.max_rtt_ms, value.mdev_ms):
        _number(rtt)
    _flag(value.reachable)
    _enum(value.packet_loss_status, PacketLossStatus)
    for legacy in (value.error, value.raw_output, value.latency_analysis, value.rtt_range_analysis):
        _free_text(legacy)
    if value.error_code is not None:
        _fail("a completed measurement has no error_code")


def _validate_dns_common(value, target, partial=False) -> None:
    if value.execution_status is not ExecutionStatus.COMPLETED and not partial:
        _fail("collected value must have a completed execution status")
    if type(value.hostname) is not str or value.hostname != target:
        _fail("DNS value hostname must match the envelope target")
    _free_text(value.error)
    if partial:
        _enum(value.execution_status, ExecutionStatus)
        _error_code(value.error_code)
    elif value.error_code is not None:
        _fail("a completed DNS value has no error_code")


def _validate_dns_query_value(value, target) -> None:
    if type(value) is not DnsQueryResult:
        _fail("dns.query value must be a DnsQueryResult")
    _validate_dns_common(value, target)
    _flag(value.resolved)
    _ip_text(value.ip_address)


def _validate_dns_latency_value(value, target) -> None:
    if type(value) is not DnsLatencyResult:
        _fail("dns.latency value must be a DnsLatencyResult")
    _validate_dns_common(value, target)
    if value.dns_status is not None:
        _text(value.dns_status)
        uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if not 1 <= len(value.dns_status) <= 32 or value.dns_status[0] not in uppercase:
            _fail("invalid DNS status")
        if not has_only_characters(value.dns_status, uppercase + ASCII_DIGITS):
            _fail("invalid DNS status")
    _flag(value.resolved)
    _number(value.dns_latency_ms)
    _count(value.answer_count, _MAX_DNS_ANSWER_COUNT)
    if value.latency_analysis is not None and type(value.latency_analysis) is not LatencyAnalysis:
        _fail("latency_analysis must be a LatencyAnalysis")


def _validate_address_list(addresses, version) -> None:
    if type(addresses) is not list:
        _fail("address lists must be lists")
    for address in addresses:
        if address is None:
            _fail("address lists must not contain None")
        _ip_text(address, version)


def _validate_address_family(family, version, legacy_addresses) -> None:
    """Check one family result and its agreement with the legacy address list."""
    if type(family) is not AddressFamilyResult:
        _fail("address family results must be AddressFamilyResult objects")
    if type(family.family) is not int or family.family != version:
        _fail("address family result has the wrong IP version")
    _enum(family.execution_status, ExecutionStatus)
    _free_text(family.error)
    _error_code(family.error_code)
    if family.execution_status is ExecutionStatus.COMPLETED:
        if family.addresses is None or family.error_code is not None:
            _fail("a completed address family has addresses and no error_code")
        _validate_address_list(family.addresses, version)
        if family.addresses != legacy_addresses:
            _fail("legacy address list must match the completed family result")
    else:
        if family.addresses is not None or family.error_code is None:
            _fail("a failed address family has no addresses and an error_code")
        if legacy_addresses:
            _fail("legacy address list of a failed family must be empty")


def _validate_dns_addresses_value(value, target, status, issues) -> None:
    if type(value) is not DnsAddressResult:
        _fail("dns.addresses value must be a DnsAddressResult")
    partial = status is CollectionStatus.PARTIAL
    _validate_dns_common(value, target, partial)
    _validate_address_list(value.ipv4_addresses, 4)
    _validate_address_list(value.ipv6_addresses, 6)

    if (value.ipv4 is None) != (value.ipv6 is None):
        _fail("address results must have both family results or neither")

    failed_families = []
    for name, family, version, legacy_addresses in (
        ("ipv4", value.ipv4, 4, value.ipv4_addresses),
        ("ipv6", value.ipv6, 6, value.ipv6_addresses),
    ):
        if family is None:
            continue
        _validate_address_family(family, version, legacy_addresses)
        if family.execution_status is not ExecutionStatus.COMPLETED:
            failed_families.append((name, family.error_code))

    if not partial:
        if failed_families:
            _fail("a completed address result must not contain failed families")
        return

    # PARTIAL: exactly one family failed, and the issues identify it.
    if len(failed_families) != 1 or value.execution_status is ExecutionStatus.COMPLETED:
        _fail("a partial address result has exactly one failed family")
    issue_families = []
    for issue in issues:
        issue_families.append((issue.field, issue.code))
    if not failed_families or sorted(issue_families) != sorted(failed_families):
        _fail("partial address issues must match the failed families")


@dataclass
class CollectionIssue:
    """Controlled collection error, without command output or exception objects."""

    code: str
    message: str
    field: Optional[str] = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Recheck mutable metadata; invalid model contracts raise ValueError."""
        if type(self.code) is not str or self.code not in COLLECTION_ISSUE_MESSAGES:
            raise ValueError("unknown collection issue code")
        if type(self.message) is not str or self.message != COLLECTION_ISSUE_MESSAGES[self.code]:
            raise ValueError("collection issue message must match its controlled code")
        if self.field is not None and (
            type(self.field) is not str
            or self.field not in _ROUTING_FIELDS + ADDRESS_FAMILY_FIELDS + LOCAL_ADDRESS_FIELDS
            + DNS_CONFIGURATION_FIELDS + INTERFACE_STATISTICS_FIELDS
        ):
            raise ValueError("collection issue field must name a routing field or an address family")


@dataclass
class CollectionResult(Generic[_T]):
    """Caller-owned result envelope; values are not copied or deeply frozen.

    COMPLETED has a value and no issues. PARTIAL has a value and identified
    failed fields. All other statuses have no value and explanatory issues.
    Empty collections, zero and False are values, not missing observations.

    Attempted operations have all three timing fields; NOT_COLLECTED and
    UNSUPPORTED have none. UNAVAILABLE permits either complete timing or none.
    Wall-clock timestamps may reverse when the system clock changes; duration
    is supplied independently from a monotonic clock and is never inferred.

    Target checks enforce only bounded, non-option ASCII structure. A future
    collector must also use the existing semantic hostname/IP validation.
    """

    operation_id: str
    source: str
    target: Optional[str]
    status: CollectionStatus
    value: Optional[_T] = None
    issues: tuple[CollectionIssue, ...] = ()
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Validate the envelope and its non-None value against the operation kind."""
        if not isinstance(self.status, CollectionStatus):
            raise ValueError("status must be a CollectionStatus")
        if type(self.operation_id) is not str:
            raise ValueError("operation_id must identify a supported diagnostic operation")
        if self.operation_id in (
            "routing", "interfaces", "listening_sockets", "local_addresses", "dns_configuration",
            "interface_statistics",
        ):
            kind = self.operation_id
            if self.target is not None:
                raise ValueError("local diagnostic operations have no target")
        elif self.operation_id.startswith("ping."):
            kind = "ping"
            if type(self.target) is not str or self.target not in _PING_TARGETS or self.operation_id != f"ping.{self.target}":
                raise ValueError("ping operation_id and predefined target must match")
        else:
            if not is_valid_dns_target_structure(self.target):
                raise ValueError("DNS target must have bounded non-option ASCII structure")
            if self.operation_id in ("dns.query", "dns.latency"):
                kind = self.operation_id
            elif self.operation_id == f"dns.addresses:{self.target}":
                kind = "dns.addresses"
            else:
                raise ValueError("operation_id must identify a supported diagnostic operation")
        if type(self.source) is not str or self.source != COLLECTION_SOURCES[kind]:
            raise ValueError("source must match the diagnostic operation")
        if not isinstance(self.issues, tuple):
            raise ValueError("issues must be a tuple of CollectionIssue objects")
        for issue in self.issues:
            if not isinstance(issue, CollectionIssue):
                raise ValueError("issues must be a tuple of CollectionIssue objects")
        seen_issues = set()
        for issue in self.issues:
            issue.validate()
            # Unique (code, field) pairs bound the tuple by the allowed codes
            # times the allowed fields of the operation; no global limit needed.
            if (issue.code, issue.field) in seen_issues:
                raise ValueError("duplicate collection issues are not allowed")
            seen_issues.add((issue.code, issue.field))
            if issue.code not in _STATUS_ISSUE_CODES[self.status]:
                raise ValueError("collection issue code contradicts collection status")
            if issue.field is not None:
                if kind == "routing" and issue.field in _ROUTING_FIELDS:
                    pass
                elif kind == "dns.addresses" and issue.field in ADDRESS_FAMILY_FIELDS:
                    pass
                elif kind == "local_addresses" and issue.field in LOCAL_ADDRESS_FIELDS:
                    pass
                elif kind == "dns_configuration" and issue.field in DNS_CONFIGURATION_FIELDS:
                    pass
                elif kind == "interface_statistics" and issue.field in INTERFACE_STATISTICS_FIELDS:
                    pass
                else:
                    raise ValueError("issue fields are defined only for routing fields and address families")
            if self.status is CollectionStatus.PARTIAL and issue.field is None:
                raise ValueError("partial results must identify failed fields")
        if self.status is CollectionStatus.COMPLETED:
            if self.value is None or self.issues:
                raise ValueError("completed results require a value and no issues")
        elif self.status is CollectionStatus.PARTIAL:
            if self.value is None or not self.issues:
                raise ValueError("partial results require a value and identified issues")
        elif self.value is not None or not self.issues:
            raise ValueError("unsuccessful or uncollected results require no value and explanatory issues")
        if self.value is not None:
            self._validate_value(kind)

        timing = (self.started_at, self.finished_at, self.duration_seconds)
        present_count = 0
        for value in timing:
            if value is not None:
                present_count += 1
        if present_count == 0:
            if self.status not in (
                CollectionStatus.UNAVAILABLE, CollectionStatus.UNSUPPORTED, CollectionStatus.NOT_COLLECTED,
            ):
                raise ValueError("attempted operations require all timing fields")
        else:
            if present_count != 3:
                raise ValueError("timing fields must be all present or all absent")
            if self.status in (CollectionStatus.UNSUPPORTED, CollectionStatus.NOT_COLLECTED):
                raise ValueError("unperformed operations must not have timing fields")
            _validate_utc(self.started_at)
            _validate_utc(self.finished_at)
            _validate_duration(self.duration_seconds)

    def _validate_value(self, kind: str) -> None:
        """Validate the observation against its operation, never transforming it."""
        if kind == "routing":
            _validate_routing_value(self.value, self.status, self.issues)
        elif kind == "interfaces":
            _validate_interfaces_value(self.value)
        elif kind == "listening_sockets":
            _validate_sockets_value(self.value)
        elif kind == "local_addresses":
            _validate_local_addresses_value(self.value, self.status, self.issues)
        elif kind == "dns_configuration":
            _validate_dns_configuration_value(self.value, self.status, self.issues)
        elif kind == "interface_statistics":
            _validate_interface_statistics_value(self.value, self.status, self.issues)
        elif kind == "ping":
            _validate_ping_value(self.value, self.target)
        elif kind == "dns.query":
            _validate_dns_query_value(self.value, self.target)
        elif kind == "dns.latency":
            _validate_dns_latency_value(self.value, self.target)
        else:
            _validate_dns_addresses_value(self.value, self.target, self.status, self.issues)


def _validate_snapshot_section(result, operation_id, value_type, item_type=None) -> None:
    if not isinstance(result, CollectionResult):
        raise ValueError("snapshot sections must be CollectionResult objects")
    result.validate()
    if result.operation_id != operation_id:
        raise ValueError("snapshot section has the wrong operation_id")
    if result.value is not None:
        if not isinstance(result.value, value_type):
            raise ValueError("snapshot section has the wrong observation type")
        if item_type is not None:
            for item in result.value:
                if not isinstance(item, item_type):
                    raise ValueError("snapshot list contains the wrong observation type")


@dataclass
class DiagnosticSnapshot:
    """Schema 1 observations over a collection interval, independent of any UI.

    UUID4 identifiers, UTC timestamps and monotonic durations are supplied by
    the caller, never generated by constructing this model. Wall-clock times
    may reverse. Results preserve requested order; targets must be unique.

    This is a mutable, caller-owned model, with no automatic defensive copies.
    A future collector must detach legacy results. A future serializer must
    revalidate the envelope and nested observation payloads, return fresh
    primitive containers, and reject non-finite measurements. Its explicit
    allowlist excludes legacy errors, raw_output, stdout/stderr, arguments,
    analysis fields and service-name guesses. This class is not an exporter,
    executable action or proof of deep immutability/integrity.
    """

    schema_version: int
    snapshot_id: str
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    routing: CollectionResult[RoutingSnapshot]
    interfaces: CollectionResult[list[NetworkInterface]]
    listening_sockets: CollectionResult[list[ListeningSocket]]
    pings: tuple[CollectionResult[PingResult], ...]
    dns_query: CollectionResult[DnsQueryResult]
    dns_latency: CollectionResult[DnsLatencyResult]
    dns_addresses: tuple[CollectionResult[DnsAddressResult], ...]
    # Optional local observation. It is not part of the schema 1 JSON export.
    system_info: SystemInfo | None = None
    # Requested shared time budget in seconds, or None for no budget, and
    # whether any operation was not started or was stopped because it ran out.
    time_budget_seconds: float | None = None
    time_budget_exhausted: bool = False
    # Local interface addresses (phase 14C.4). None in snapshots built by older
    # code; the collector always fills it. Not part of the schema 1 JSON export.
    local_addresses: CollectionResult[LocalIpConfiguration] | None = None
    # Local DNS configuration (phase 14C.5); same convention as local_addresses.
    dns_configuration: CollectionResult[DnsConfiguration] | None = None
    # Interface link details and counters (phase 14C.6); same convention.
    interface_statistics: CollectionResult[InterfaceStatisticsReport] | None = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Recheck schema and section contracts without reinterpreting observations."""
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError("snapshot schema_version must be 1")
        if type(self.snapshot_id) is not str:
            raise ValueError("snapshot_id must be a canonical UUID4 string")
        try:
            identifier = UUID(self.snapshot_id)
        except ValueError as error:
            raise ValueError("snapshot_id must be a canonical UUID4 string") from error
        if identifier.version != 4 or str(identifier) != self.snapshot_id:
            raise ValueError("snapshot_id must be a canonical UUID4 string")
        _validate_utc(self.started_at)
        _validate_utc(self.finished_at)
        _validate_duration(self.duration_seconds)
        _validate_snapshot_section(self.routing, "routing", RoutingSnapshot)
        _validate_snapshot_section(self.interfaces, "interfaces", list, NetworkInterface)
        _validate_snapshot_section(self.listening_sockets, "listening_sockets", list, ListeningSocket)
        _validate_snapshot_section(self.dns_query, "dns.query", DnsQueryResult)
        _validate_snapshot_section(self.dns_latency, "dns.latency", DnsLatencyResult)
        if self.local_addresses is not None:
            _validate_snapshot_section(self.local_addresses, "local_addresses", LocalIpConfiguration)
        if self.dns_configuration is not None:
            _validate_snapshot_section(self.dns_configuration, "dns_configuration", DnsConfiguration)
        if self.interface_statistics is not None:
            _validate_snapshot_section(self.interface_statistics, "interface_statistics", InterfaceStatisticsReport)
        if self.time_budget_seconds is not None and not is_valid_time_budget(self.time_budget_seconds):
            raise ValueError("time_budget_seconds must be None or a valid time budget")
        if type(self.time_budget_exhausted) is not bool:
            raise ValueError("time_budget_exhausted must be a bool")
        if self.time_budget_exhausted and self.time_budget_seconds is None:
            raise ValueError("a snapshot without a time budget cannot exhaust it")
        if self.system_info is not None and type(self.system_info) is not SystemInfo:
            raise ValueError("system_info must be SystemInfo or None")
        if self.system_info is not None:
            self.system_info.validate()
        for results, kind, value_type in (
            (self.pings, "ping", PingResult),
            (self.dns_addresses, "dns.addresses", DnsAddressResult),
        ):
            if not isinstance(results, tuple) or len(results) > 4:
                raise ValueError("snapshot target groups must be tuples with at most four results")
            targets = []
            for result in results:
                if not isinstance(result, CollectionResult):
                    raise ValueError("snapshot target groups must contain CollectionResult objects")
                if kind == "ping":
                    operation_id = f"ping.{result.target}"
                else:
                    operation_id = f"dns.addresses:{result.target}"
                _validate_snapshot_section(result, operation_id, value_type)
                if result.target in targets:
                    raise ValueError("snapshot target groups must not contain duplicate targets")
                targets.append(result.target)
