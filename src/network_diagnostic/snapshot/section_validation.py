"""Validation of the value stored in each snapshot section."""

import ipaddress
import math

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.common.validation import (
    ASCII_DIGITS, has_only_characters, is_ascii_digits, validate_interface_name,
    validate_ipv4_address,
)
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
    LatencyAnalysis, LinkDnsServers, RESOLV_CONF_SOURCES, SYSTEMD_RESOLVED_FILES,
    is_valid_search_domain,
)
from network_diagnostic.diagnostics.icmp.models import PacketLossStatus, PingResult
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LOCAL_ADDRESS_FLAGS,
    LocalAddress, LocalIpConfiguration, NetworkInterface, STATISTICS_SOURCES, TrafficCounters,
    is_valid_counter, is_valid_operational_state, is_valid_scope_text,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningSocket
from network_diagnostic.snapshot.status import ANY_FAILURE_CODES, CollectionStatus, ROUTING_FIELDS

# C0 controls, DEL and C1 controls. Observed strings are rejected, never cleaned.
_MAX_PORT = 65535
# Largest integer that JSON consumers (JavaScript) represent exactly.
MAX_SAFE_INTEGER = 2**53 - 1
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
        if type(value) is int and value > MAX_SAFE_INTEGER:
            valid = False
    except OverflowError:
        valid = False
    if not valid:
        _fail("measurement must be finite, non-negative and within its range")


def _count(value, maximum=None) -> None:
    if value is None:
        return
    if type(value) is not int or value < 0 or value > MAX_SAFE_INTEGER or (maximum is not None and value > maximum):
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
    if value is not None and (type(value) is not str or value not in ANY_FAILURE_CODES + ("unsupported_operation",)):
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


def validate_routing_value(value, status, issues) -> None:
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
        if type(key) is not str or key not in ROUTING_FIELDS or type(message) is not str:
            _fail("routing errors must map routing field names to strings")
    _validate_error_codes(value.error_codes, ROUTING_FIELDS)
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


def validate_interfaces_value(value) -> None:
    if type(value) is not list:
        _fail("interfaces value must be a list")
    for item in value:
        if type(item) is not NetworkInterface:
            _fail("interfaces list must hold NetworkInterface objects")
        for text in (item.device, item.interface_type, item.state, item.connection):
            _text(text)


def validate_sockets_value(value) -> None:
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


def validate_local_addresses_value(value, status, issues) -> None:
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
        if interface.interface_index > MAX_SAFE_INTEGER:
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


def validate_dns_configuration_value(value, status, issues) -> None:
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
            if type(link.interface_index) is not int or not 1 <= link.interface_index <= MAX_SAFE_INTEGER:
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


def validate_interface_statistics_value(value, status, issues) -> None:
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
        if type(item.interface_index) is not int or not 1 <= item.interface_index <= MAX_SAFE_INTEGER:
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


def validate_ping_value(value, target) -> None:
    if type(value) is not PingResult:
        _fail("ping value must be a PingResult")
    if value.execution_status is not ExecutionStatus.COMPLETED:
        _fail("collected value must have a completed execution status")
    if type(value.target) is not str or value.target != target:
        _fail("ping value target must match the envelope target")
    _count(value.packets_sent)
    _count(value.packets_received)
    _count(value.icmp_errors)
    family = value.address_family
    if family is not None and (type(family) is not int or family not in (4, 6)):
        _fail("ping address_family must be 4, 6 or None")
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


def validate_dns_query_value(value, target) -> None:
    if type(value) is not DnsQueryResult:
        _fail("dns.query value must be a DnsQueryResult")
    _validate_dns_common(value, target)
    _flag(value.resolved)
    _ip_text(value.ip_address)


def validate_dns_latency_value(value, target) -> None:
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


def validate_dns_addresses_value(value, target, status, issues) -> None:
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
