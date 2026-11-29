"""UI-independent application interface to the diagnostic engine.

The CLI and a future GUI call these functions instead of the engine modules.
The functions are synchronous, keep no state between calls, never print or
prompt, and return the dataclasses from network_diagnostic.core.models.

Error contract:

- Invalid caller input raises ValidationError before any command runs. Ping
  keeps its own contract and returns a failed PingResult instead.
- A function built on one diagnostic operation lets CommandError and
  ParsingError propagate. Measurements, including negative ones, are results.
- A function built on independent operations returns the parts that succeeded
  and records the error of each failed part in its result, with a controlled
  error code (see core.exceptions.diagnostic_error_code()).
- Programming errors are never caught.

collect_diagnostic_snapshot() combines the operations below into one
DiagnosticSnapshot. It validates all input before any command runs, runs the
operations one after another and records each failed, timed out, unavailable,
unsupported or unrequested operation in its own CollectionResult. Only
CommandError (with its subclasses), ParsingError and DependencyUnavailableError
are mapped to results, each
with the structured issue code of its exception class; programming errors
propagate. On other platforms than Linux no command runs.

Network traffic of the default request: the pings to "internet" and
"google.com" send ICMP packets to external hosts, and the DNS query, DNS
latency test and address lookups send DNS requests for google.com,
wikipedia.com, example.com and yle.fi through the system resolver. Purely local
collection is possible with ping_targets=(), address_hostnames=() and
include_dns_query=False and include_dns_latency=False; the include_* flags and
empty target tuples disable the matching operations. The "localhost" and
"gateway" pings stay on the local host and local network.
"""

from datetime import datetime, timezone
import sys
import time
from typing import Sequence
import uuid

from network_diagnostic.core import analysis, dns, network, parsers, ping, system_info
from network_diagnostic.core.exceptions import (
    CommandError, DependencyUnavailableError, ParsingError, ValidationError, diagnostic_error_code,
)
from network_diagnostic.core.models import (
    COLLECTION_ISSUE_MESSAGES, COLLECTION_SOURCES, FAILURE_ISSUE_CODES, MAX_SNAPSHOT_TIME_BUDGET_SECONDS,
    SKIPPED_ISSUE_CODES, TIMEOUT_ISSUE_CODES, UNAVAILABLE_ISSUE_CODES, AddressFamilyResult, SystemInfoIssue,
    is_valid_time_budget, CollectionIssue, CollectionResult, CollectionStatus,
    DiagnosticSnapshot, DnsAddressResult, DnsLatencyResult, DnsQueryResult, ExecutionStatus,
    InterfaceAddresses, LocalAddress, LocalIpConfiguration, DnsConfiguration, LinkDnsServers,
    InterfaceStatistics, InterfaceStatisticsReport, TrafficCounters,
    ListeningPortReport, ListeningSocket, NetworkInterface, PingResult, RoutingSnapshot, SystemInfo,
)
from network_diagnostic.core.validation import is_valid_dns_target_structure, validate_host


DEFAULT_DNS_HOSTNAME = "google.com"
ADDRESS_LOOKUP_HOSTNAMES = ("google.com", "wikipedia.com", "example.com", "yle.fi")

# Errors of an independent part that are recorded instead of raised.
_PART_ERRORS = (CommandError, ParsingError, DependencyUnavailableError)


def get_connection_status() -> bool:
    """Return True when NetworkManager reports a connected non-loopback device.

    Raises CommandError or ParsingError when the status cannot be read.
    """
    return network.get_network_plugin()


def run_ping_diagnostic(target: str, *, deadline: float | None = None) -> PingResult:
    """Ping a predefined target: "localhost", "gateway", "internet" or "google.com".

    Never raises a DiagnosticError: unknown targets, invalid input and technical
    failures are returned as a FAILED or TIMEOUT PingResult with an error.
    `deadline` is an optional time.monotonic() deadline (see
    collect_diagnostic_snapshot()); a ping that cannot start before it is SKIPPED.
    """
    return _call_with_deadline(ping.run_ping_diagnostic, (target,), deadline)


def run_dns_query(hostname: str = DEFAULT_DNS_HOSTNAME) -> DnsQueryResult:
    """Resolve a hostname with the system resolver.

    A name that is not found is a completed result with resolved=False.
    Raises ValidationError for an invalid hostname and CommandError when getent fails.
    """
    return dns.dns_query(hostname)


def run_dns_latency_test(hostname: str = DEFAULT_DNS_HOSTNAME) -> DnsLatencyResult:
    """Measure the DNS response time and classify it when it was measured.

    latency_analysis stays None when no response time is available. Raises
    ValidationError for an invalid hostname and CommandError when dig fails.
    """
    result = dns.dns_latency(hostname)

    if result.dns_latency_ms is not None:
        result.latency_analysis = analysis.dns_latency_analyzation(result)

    return result


def lookup_ip_addresses(hostnames: Sequence[str] = ADDRESS_LOOKUP_HOSTNAMES) -> list[DnsAddressResult]:
    """Look up the IPv4 and IPv6 addresses of each hostname, in the given order.

    All hostnames are validated before any lookup, and an invalid one raises
    ValidationError. IPv4 and IPv6 are looked up independently: the `ipv4` and
    `ipv6` family results keep their own status, addresses and error_code, and
    a failure of one family keeps the addresses of the other in the legacy
    lists. execution_status is COMPLETED only when both families completed;
    otherwise it is TIMEOUT or FAILED and error/error_code describe the first
    failed family. A failed lookup does not stop the others.
    Accepts a list or a tuple of hostnames.
    """
    if not isinstance(hostnames, (list, tuple)):
        raise ValidationError("hostnames must be a list or tuple of strings")

    for hostname in hostnames:
        validate_host(hostname)

    results = []
    for hostname in hostnames:
        results.append(dns.lookup_addresses(hostname))

    return results


def get_listening_ports(*, deadline: float | None = None) -> ListeningPortReport:
    """Return listening TCP and unconnected UDP sockets, their counts and service names.

    The result is all-or-nothing: an unrecognized `ss` line raises ParsingError
    so that a partial list is never presented as complete. Raises CommandError
    when ss fails.
    """
    rows = parsers.parse_ss_output(_call_with_deadline(network.get_listening_sockets, (), deadline))
    sockets = analysis.get_open_ports(rows)

    return ListeningPortReport(
        sockets=sockets,
        counts=analysis.count_open_ports(sockets),
        services=analysis.analyze_open_ports(sockets),
    )


def get_routing_snapshot(*, deadline: float | None = None) -> RoutingSnapshot:
    """Return the hostname, the default-route interface, IPv4 address and gateway.

    The routing table is read once. The hostname does not depend on it, so each
    is collected even if the other fails. The interface, address and gateway are
    read from the routing table only when it is available. Failed parts are
    recorded in `errors` (message) and `error_codes` (controlled code) instead
    of being raised. With a time.monotonic() `deadline`, a part that cannot
    start before it is recorded with the code "time_budget_exhausted".
    """
    snapshot = RoutingSnapshot()

    try:
        snapshot.routes = _call_with_deadline(network.get_ip_route, (), deadline)
    except _PART_ERRORS as error:
        _record_routing_error(snapshot, "routes", error)

    try:
        snapshot.hostname = _call_with_deadline(network.get_hostname, (), deadline)
    except _PART_ERRORS as error:
        _record_routing_error(snapshot, "hostname", error)

    if snapshot.routes is None:
        return snapshot

    try:
        snapshot.interface = network.get_nic(snapshot.routes)
    except _PART_ERRORS as error:
        _record_routing_error(snapshot, "interface", error)

    # Only get_ip() may run a command (ip addr) when the route has no source.
    try:
        snapshot.ip_address = _call_with_deadline(network.get_ip, (snapshot.routes,), deadline)
    except _PART_ERRORS as error:
        _record_routing_error(snapshot, "ip_address", error)

    try:
        snapshot.gateway = network.get_gateway(snapshot.routes)
    except _PART_ERRORS as error:
        _record_routing_error(snapshot, "gateway", error)

    return snapshot


def _record_routing_error(snapshot: RoutingSnapshot, name: str, error) -> None:
    snapshot.errors[name] = str(error)
    snapshot.error_codes[name] = diagnostic_error_code(error)


def get_network_interfaces(*, deadline: float | None = None) -> list[NetworkInterface]:
    """Return NetworkManager device states and connection names.

    Raises CommandError when nmcli fails.
    """
    return parsers.parse_nmcli_output(_call_with_deadline(network.nmcli_status, (), deadline))


def get_local_ip_configuration(*, deadline: float | None = None) -> LocalIpConfiguration:
    """Return the IPv4 and IPv6 addresses and prefixes of every local interface.

    Reads `ip -j address show` once. Interfaces without addresses have an empty
    list. Invalid entries are counted (rejected_interface_count,
    rejected_address_count) and the valid ones are kept. Raises CommandError
    when ip fails and ParsingError when its output is not valid JSON.
    """
    return _call_with_deadline(network.get_local_ip_configuration, (), deadline)


def get_dns_configuration(*, deadline: float | None = None) -> DnsConfiguration:
    """Return the local DNS configuration; no DNS query is sent.

    Reads /etc/resolv.conf safely (one accepted link to a well-known resolver
    file) and, only for a systemd-resolved file, runs `resolvectl dns`. Failed
    parts are recorded as controlled codes (resolv_conf_error_code,
    resolver_servers_error_code) instead of being raised.
    """
    return _call_with_deadline(dns.get_dns_configuration, (), deadline)


def get_interface_statistics(*, deadline: float | None = None) -> InterfaceStatisticsReport:
    """Return MTU, operational state, UP/LOWER_UP flags and cumulative traffic counters.

    Reads `ip -j -s link show` once. Counters are cumulative since they were
    last reset; a single value says nothing about when traffic, errors or drops
    happened, and no rate is computed. Missing values are None; invalid ones
    are None and counted (invalid_field_count, rejected_interface_count).
    Raises CommandError when ip fails and ParsingError for malformed JSON.
    """
    return _call_with_deadline(network.get_interface_statistics, (), deadline)


def get_system_info() -> SystemInfo:
    """Return local Linux observations with structured source and field issues."""
    return system_info.collect_system_info()


DEFAULT_PING_TARGETS = ("localhost", "gateway", "internet", "google.com")
_MAX_TARGETS = 4
_ROUTING_FIELDS = ("hostname", "interface", "ip_address", "gateway", "routes")
_ROUTING_DEPENDENTS = ("interface", "ip_address", "gateway")


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _new_snapshot_id() -> str:
    # uuid4 is random; uuid1 would leak the MAC address.
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _monotonic() -> float:
    return time.monotonic()


def _validate_host_argument(hostname) -> None:
    if type(hostname) is not str:
        raise ValidationError("hostname must be a string")
    validate_host(hostname)
    if not is_valid_dns_target_structure(hostname):
        raise ValidationError("hostname has an unsupported structure")


def _validate_time_budget(time_budget) -> None:
    if time_budget is None:
        return
    if not is_valid_time_budget(time_budget):
        raise ValidationError(
            f"time_budget must be None or a number above 0 and at most "
            f"{MAX_SNAPSHOT_TIME_BUDGET_SECONDS} seconds"
        )


def _deadline_passed(deadline) -> bool:
    if deadline is None:
        return False
    return _monotonic() >= deadline


def _call_with_deadline(function, arguments, deadline):
    """Call function(*arguments), adding deadline=... only when a budget exists."""
    if deadline is None:
        return function(*arguments)
    return function(*arguments, deadline=deadline)


def _validate_snapshot_request(ping_targets, address_hostnames, dns_hostname, flags):
    """Validate every argument and return the targets as new tuples."""
    if type(ping_targets) not in (list, tuple) or type(address_hostnames) not in (list, tuple):
        raise ValidationError("targets must be a list or tuple of strings")
    ping_targets = tuple(ping_targets)
    address_hostnames = tuple(address_hostnames)

    if len(ping_targets) > _MAX_TARGETS or len(address_hostnames) > _MAX_TARGETS:
        raise ValidationError("at most four targets are allowed per group")
    for target in ping_targets:
        if type(target) is not str or target not in DEFAULT_PING_TARGETS:
            raise ValidationError("unknown ping target")
    for hostname in address_hostnames:
        _validate_host_argument(hostname)
    if len(set(ping_targets)) != len(ping_targets) or len(set(address_hostnames)) != len(address_hostnames):
        raise ValidationError("targets must not contain duplicates")
    _validate_host_argument(dns_hostname)
    for flag in flags:
        if type(flag) is not bool:
            raise ValidationError("include flags must be booleans")

    return ping_targets, address_hostnames


def _issue(code: str, field=None) -> CollectionIssue:
    return CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field)


def _invalid_outcome():
    return CollectionStatus.FAILED, None, (_issue("invalid_result"),)


def _is_failure_code(code) -> bool:
    if type(code) is not str:
        return False
    if code in FAILURE_ISSUE_CODES or code in TIMEOUT_ISSUE_CODES:
        return True
    return code in UNAVAILABLE_ISSUE_CODES or code in SKIPPED_ISSUE_CODES


def _failure_status(codes) -> CollectionStatus:
    """Status of an operation whose every part failed or was not started.

    Parts that were not started because the time budget ran out do not decide
    the status when other parts were attempted. When no part was attempted,
    the status is NOT_COLLECTED.
    """
    attempted_codes = []
    for code in codes:
        if code not in SKIPPED_ISSUE_CODES:
            attempted_codes.append(code)
    if not attempted_codes:
        return CollectionStatus.NOT_COLLECTED

    all_timeouts = True
    all_unavailable = True
    for code in attempted_codes:
        if code not in TIMEOUT_ISSUE_CODES:
            all_timeouts = False
        if code not in UNAVAILABLE_ISSUE_CODES:
            all_unavailable = False
    if all_timeouts:
        return CollectionStatus.TIMEOUT
    if all_unavailable:
        return CollectionStatus.UNAVAILABLE
    return CollectionStatus.FAILED


def _execution_outcome(legacy, value_type, detach):
    """Map a legacy result with an execution status; None means an invalid object.

    The legacy error_code keeps the original cause. A result without one (for
    example, from older code) gets the generic code of its execution status.
    """
    if type(legacy) is not value_type:
        return None
    if legacy.execution_status is ExecutionStatus.COMPLETED:
        return CollectionStatus.COMPLETED, detach(legacy), ()
    if legacy.execution_status not in (ExecutionStatus.TIMEOUT, ExecutionStatus.FAILED, ExecutionStatus.SKIPPED):
        return None

    code = legacy.error_code
    if code is None:
        if legacy.execution_status is ExecutionStatus.TIMEOUT:
            code = "command_timeout"
        else:
            code = "measurement_failed"
    if not _is_failure_code(code):
        return None
    return _failure_status((code,)), None, (_issue(code),)


def _detach_ping(legacy):
    return PingResult(
        target=legacy.target, execution_status=legacy.execution_status,
        packets_sent=legacy.packets_sent, packets_received=legacy.packets_received,
        packet_loss_percent=legacy.packet_loss_percent, min_rtt_ms=legacy.min_rtt_ms,
        avg_rtt_ms=legacy.avg_rtt_ms, max_rtt_ms=legacy.max_rtt_ms, mdev_ms=legacy.mdev_ms,
        reachable=legacy.reachable, packet_loss_status=legacy.packet_loss_status,
        icmp_errors=legacy.icmp_errors,
    )


def _detach_dns_query(legacy):
    return DnsQueryResult(
        hostname=legacy.hostname, execution_status=legacy.execution_status,
        resolved=legacy.resolved, ip_address=legacy.ip_address,
    )


def _detach_dns_latency(legacy):
    return DnsLatencyResult(
        hostname=legacy.hostname, execution_status=legacy.execution_status,
        dns_status=legacy.dns_status, resolved=legacy.resolved,
        dns_latency_ms=legacy.dns_latency_ms, answer_count=legacy.answer_count,
    )


def _detach_family(family):
    """Copy a family result without its legacy error text."""
    if family is None:
        return None
    addresses = None
    if type(family.addresses) is list:
        addresses = list(family.addresses)
    return AddressFamilyResult(
        family=family.family, execution_status=family.execution_status,
        addresses=addresses, error_code=family.error_code,
    )


def _detach_dns_addresses(legacy):
    if type(legacy.ipv4_addresses) is not list or type(legacy.ipv6_addresses) is not list:
        return None
    return DnsAddressResult(
        hostname=legacy.hostname, execution_status=legacy.execution_status,
        ipv4_addresses=list(legacy.ipv4_addresses), ipv6_addresses=list(legacy.ipv6_addresses),
        error_code=legacy.error_code,
        ipv4=_detach_family(legacy.ipv4), ipv6=_detach_family(legacy.ipv6),
    )


def _interpret_ping(legacy):
    return _execution_outcome(legacy, PingResult, _detach_ping)


def _interpret_dns_query(legacy):
    return _execution_outcome(legacy, DnsQueryResult, _detach_dns_query)


def _interpret_dns_latency(legacy):
    return _execution_outcome(legacy, DnsLatencyResult, _detach_dns_latency)


def _interpret_dns_addresses(legacy):
    if type(legacy) is not DnsAddressResult:
        return None
    if legacy.ipv4 is None and legacy.ipv6 is None:
        # A result without family details: the whole lookup succeeded or failed.
        outcome = _execution_outcome(legacy, DnsAddressResult, _detach_dns_addresses)
        if outcome is None:
            return None
        status, value, issues = outcome
        if status is CollectionStatus.COMPLETED and value is None:
            return None
        return outcome

    issues = []
    for name, family in (("ipv4", legacy.ipv4), ("ipv6", legacy.ipv6)):
        if type(family) is not AddressFamilyResult:
            return None
        if family.execution_status is not ExecutionStatus.COMPLETED:
            if not _is_failure_code(family.error_code):
                return None
            issues.append(_issue(family.error_code, name))

    value = _detach_dns_addresses(legacy)
    if value is None:
        return None
    if not issues:
        return CollectionStatus.COMPLETED, value, ()
    if len(issues) == 1:
        # One family completed: its addresses, even an empty list, are kept.
        return CollectionStatus.PARTIAL, value, tuple(issues)

    codes = []
    for issue in issues:
        codes.append(issue.code)
    return _failure_status(codes), None, tuple(issues)


def _interpret_interfaces(legacy):
    if type(legacy) is not list:
        return None
    value = []
    for item in legacy:
        if type(item) is not NetworkInterface:
            return None
        value.append(NetworkInterface(
            device=item.device, interface_type=item.interface_type,
            state=item.state, connection=item.connection,
        ))
    return CollectionStatus.COMPLETED, value, ()


def _interpret_sockets(legacy):
    if type(legacy) is not ListeningPortReport or type(legacy.sockets) is not list:
        return None
    value = []
    for item in legacy.sockets:
        if type(item) is not ListeningSocket:
            return None
        value.append(ListeningSocket(
            protocol=item.protocol, state=item.state, local_address=item.local_address,
            local_port=item.local_port, peer_address=item.peer_address, peer_port=item.peer_port,
        ))
    return CollectionStatus.COMPLETED, value, ()


def _interpret_local_addresses(legacy):
    if type(legacy) is not LocalIpConfiguration or type(legacy.interfaces) is not list:
        return None
    interfaces = []
    rejected_addresses = 0
    for item in legacy.interfaces:
        if type(item) is not InterfaceAddresses or type(item.addresses) is not list:
            return None
        addresses = []
        for address in item.addresses:
            if type(address) is not LocalAddress:
                return None
            addresses.append(LocalAddress(
                family=address.family, address=address.address, prefix_length=address.prefix_length,
                scope=address.scope, flags=address.flags,
            ))
        interfaces.append(InterfaceAddresses(
            interface_index=item.interface_index, interface_name=item.interface_name,
            addresses=addresses, rejected_address_count=item.rejected_address_count,
            unrecognized_address_count=item.unrecognized_address_count,
        ))
        if type(item.rejected_address_count) is int:
            rejected_addresses += item.rejected_address_count

    value = LocalIpConfiguration(interfaces=interfaces, rejected_interface_count=legacy.rejected_interface_count)
    # Rejected entries do not hide the valid ones: the result is PARTIAL. When
    # no valid interface is left, nothing usable was observed: FAILED.
    issues = []
    if type(legacy.rejected_interface_count) is int and legacy.rejected_interface_count > 0:
        issues.append(_issue("parsing_failed", "interfaces"))
    if rejected_addresses > 0:
        issues.append(_issue("parsing_failed", "addresses"))
    if issues and not interfaces:
        return CollectionStatus.FAILED, None, (_issue("parsing_failed"),)
    if issues:
        return CollectionStatus.PARTIAL, value, tuple(issues)
    return CollectionStatus.COMPLETED, value, ()


def _copy_servers(servers):
    """Return a new list of strings, or None when the value is not a list."""
    if type(servers) is not list:
        return None
    return list(servers)


def _interpret_dns_configuration(legacy):
    if type(legacy) is not DnsConfiguration:
        return None

    if legacy.resolv_conf_error_code is not None:
        # Without resolv.conf nothing was observed (resolvectl is not asked).
        code = legacy.resolv_conf_error_code
        if not _is_failure_code(code):
            return None
        return _failure_status((code,)), None, (_issue(code),)

    nameservers = _copy_servers(legacy.nameservers)
    search_domains = _copy_servers(legacy.search_domains)
    if nameservers is None or search_domains is None:
        return None
    link_servers = None
    if legacy.link_servers is not None:
        if type(legacy.link_servers) is not list:
            return None
        link_servers = []
        for link in legacy.link_servers:
            if type(link) is not LinkDnsServers:
                return None
            link_servers.append(LinkDnsServers(
                interface_index=link.interface_index, interface_name=link.interface_name,
                servers=_copy_servers(link.servers),
            ))
    value = DnsConfiguration(
        resolv_conf_source=legacy.resolv_conf_source, nameservers=nameservers, search_domains=search_domains,
        rejected_nameserver_count=legacy.rejected_nameserver_count,
        rejected_search_count=legacy.rejected_search_count,
        global_servers=_copy_servers(legacy.global_servers), link_servers=link_servers,
        unsupported_server_count=legacy.unsupported_server_count,
    )

    issues = []
    if type(legacy.rejected_nameserver_count) is int and legacy.rejected_nameserver_count > 0:
        issues.append(_issue("parsing_failed", "nameservers"))
    if type(legacy.rejected_search_count) is int and legacy.rejected_search_count > 0:
        issues.append(_issue("parsing_failed", "search_domains"))
    if legacy.resolver_servers_error_code is not None:
        code = legacy.resolver_servers_error_code
        if not _is_failure_code(code):
            return None
        issues.append(_issue(code, "resolver_servers"))
    elif type(legacy.unsupported_server_count) is int and legacy.unsupported_server_count > 0:
        # The servers are kept, but the list is not complete.
        issues.append(_issue("parsing_failed", "resolver_servers"))

    if issues:
        return CollectionStatus.PARTIAL, value, tuple(issues)
    return CollectionStatus.COMPLETED, value, ()


def _copy_counters(counters):
    """Copy TrafficCounters (the caller has checked the type), or keep None."""
    if counters is None:
        return None
    return TrafficCounters(
        bytes=counters.bytes, packets=counters.packets, errors=counters.errors, dropped=counters.dropped,
    )


def _interpret_interface_statistics(legacy):
    if type(legacy) is not InterfaceStatisticsReport or type(legacy.interfaces) is not list:
        return None
    interfaces = []
    invalid_fields = 0
    for item in legacy.interfaces:
        if type(item) is not InterfaceStatistics:
            return None
        if item.rx is not None and type(item.rx) is not TrafficCounters:
            return None
        if item.tx is not None and type(item.tx) is not TrafficCounters:
            return None
        interfaces.append(InterfaceStatistics(
            interface_index=item.interface_index, interface_name=item.interface_name, mtu=item.mtu,
            operational_state=item.operational_state, administrative_up=item.administrative_up,
            lower_up=item.lower_up, rx=_copy_counters(item.rx), tx=_copy_counters(item.tx),
            statistics_source=item.statistics_source, invalid_field_count=item.invalid_field_count,
        ))
        if type(item.invalid_field_count) is int:
            invalid_fields += item.invalid_field_count

    value = InterfaceStatisticsReport(interfaces=interfaces, rejected_interface_count=legacy.rejected_interface_count)
    issues = []
    if type(legacy.rejected_interface_count) is int and legacy.rejected_interface_count > 0:
        issues.append(_issue("parsing_failed", "interfaces"))
    if invalid_fields > 0:
        issues.append(_issue("parsing_failed", "fields"))
    # As for local addresses: nothing usable left is FAILED, otherwise PARTIAL.
    if issues and not interfaces:
        return CollectionStatus.FAILED, None, (_issue("parsing_failed"),)
    if issues:
        return CollectionStatus.PARTIAL, value, tuple(issues)
    return CollectionStatus.COMPLETED, value, ()


def _interpret_routing(legacy):
    if type(legacy) is not RoutingSnapshot or type(legacy.errors) is not dict:
        return None
    for key in legacy.errors:
        if type(key) is not str or key not in _ROUTING_FIELDS:
            return None
    if legacy.routes is not None and type(legacy.routes) is not list:
        return None

    if type(legacy.error_codes) is not dict:
        return None

    routes = None
    if legacy.routes is not None:
        routes = list(legacy.routes)
    value = RoutingSnapshot(
        hostname=legacy.hostname, interface=legacy.interface, ip_address=legacy.ip_address,
        gateway=legacy.gateway,
        routes=routes,
        errors={},
    )
    failed_fields = []
    for name in _ROUTING_FIELDS:
        if name in legacy.errors:
            failed_fields.append(name)
    if not failed_fields:
        return CollectionStatus.COMPLETED, value, ()

    issues = []
    codes = []
    for name in failed_fields:
        # A field error without a controlled code (older code) stays generic.
        code = legacy.error_codes.get(name, "measurement_failed")
        if not _is_failure_code(code):
            return None
        issues.append(_issue(code, name))
        codes.append(code)
    usable = False
    for observation in (value.hostname, value.interface, value.ip_address, value.gateway, value.routes):
        if observation is not None:
            usable = True
            break
    if not usable:
        return _failure_status(codes), None, tuple(issues)

    # Without the routing table the dependent fields were not attempted.
    if "routes" in legacy.errors:
        for name in _ROUTING_DEPENDENTS:
            issues.append(_issue("dependency_unavailable", name))
    return CollectionStatus.PARTIAL, value, tuple(issues)


def _unperformed(operation_id, kind, target, status, code) -> CollectionResult:
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target,
        status=status, value=None, issues=(_issue(code),),
    )


def _build_result(operation_id, kind, target, timing, status, value, issues) -> CollectionResult:
    if status is CollectionStatus.NOT_COLLECTED:
        # The time budget ran out before the measurement started, so no
        # observation exists. A not-collected result has no timing, even
        # when a preparatory command ran (for example the route read of
        # the gateway ping).
        return CollectionResult(
            operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target,
            status=status, value=value, issues=issues,
        )
    return CollectionResult(
        operation_id=operation_id, source=COLLECTION_SOURCES[kind], target=target,
        status=status, value=value, issues=issues, **timing,
    )


def _attempt(operation_id, kind, target, function, interpret, arguments, deadline) -> CollectionResult:
    """Run one operation with timing and map only the expected exceptions."""
    started_at = _utc_now()
    start = _monotonic()
    legacy = None
    failure = None
    try:
        legacy = _call_with_deadline(function, arguments, deadline)
    except _PART_ERRORS as error:
        code = diagnostic_error_code(error)
        failure = (_failure_status((code,)), code)
    end = _monotonic()
    finished_at = _utc_now()
    timing = {"started_at": started_at, "finished_at": finished_at, "duration_seconds": end - start}

    if failure is not None:
        failure_status, code = failure
        return _build_result(operation_id, kind, target, timing, failure_status, None, (_issue(code),))

    outcome = interpret(legacy)
    if outcome is None:
        status, value, issues = _invalid_outcome()
        return _build_result(operation_id, kind, target, timing, status, value, issues)
    status, value, issues = outcome
    try:
        return _build_result(operation_id, kind, target, timing, status, value, issues)
    except ValueError:
        # The interpreted observation did not pass the model validation.
        status, value, issues = _invalid_outcome()
        return _build_result(operation_id, kind, target, timing, status, value, issues)


def _collect(
    operation_id, kind, target, requested, linux, function, interpret, deadline=None, arguments=(),
) -> CollectionResult:
    if not requested:
        return _unperformed(operation_id, kind, target, CollectionStatus.NOT_COLLECTED, "not_requested")
    if not linux:
        return _unperformed(operation_id, kind, target, CollectionStatus.UNSUPPORTED, "unsupported_platform")
    if _deadline_passed(deadline):
        return _unperformed(operation_id, kind, target, CollectionStatus.NOT_COLLECTED, "time_budget_exhausted")
    return _attempt(operation_id, kind, target, function, interpret, arguments, deadline)


def _budget_was_exhausted(results, system_info) -> bool:
    """True when any operation or part was not started or was stopped by the budget."""
    for result in results:
        for issue in result.issues:
            if issue.code in ("time_budget_exhausted", "time_budget_interrupted"):
                return True
    if system_info is not None:
        for issue in system_info.issues:
            if issue.code == "time_budget_exhausted":
                return True
    return False


def collect_diagnostic_snapshot(
    *,
    ping_targets: tuple[str, ...] | list[str] = DEFAULT_PING_TARGETS,
    dns_hostname: str = DEFAULT_DNS_HOSTNAME,
    address_hostnames: tuple[str, ...] | list[str] = ADDRESS_LOOKUP_HOSTNAMES,
    include_routing: bool = True,
    include_interfaces: bool = True,
    include_listening_sockets: bool = True,
    include_dns_query: bool = True,
    include_dns_latency: bool = True,
    include_system_info: bool = False,
    time_budget: float | None = None,
    include_local_addresses: bool = False,
    include_dns_configuration: bool = False,
    include_interface_statistics: bool = False,
) -> DiagnosticSnapshot:
    """Collect one DiagnosticSnapshot, running the operations one after another.

    Order: routing, interfaces, listening sockets, local addresses, DNS
    configuration and interface statistics (each only with its include_*
    flag set to True, so the default request is unchanged), pings
    in the requested order, DNS query, DNS latency, address lookups in the
    requested order.
    Invalid input raises ValidationError before any command runs. On other
    platforms than Linux no command runs and requested operations are
    UNSUPPORTED. Operations that are not requested are NOT_COLLECTED.

    The default request sends ICMP packets to external hosts ("internet" and
    "google.com") and DNS requests for google.com, wikipedia.com, example.com
    and yle.fi. The include_* flags and empty ping_targets and
    address_hostnames tuples allow purely local collection.

    Optional system_info is a local observation and is not included in schema 1
    JSON exports.

    time_budget (seconds) is one shared limit for the whole request; None (the
    default) keeps the earlier behavior without a limit. It must be above 0 and
    at most MAX_SNAPSHOT_TIME_BUDGET_SECONDS (bool, NaN and infinities are
    rejected). One time.monotonic() deadline is computed once and passed to
    every operation and every command: no new command starts after it, and a
    command never runs longer than the time that is left. Operations not
    started are NOT_COLLECTED with "time_budget_exhausted"; a command stopped
    by the budget is "time_budget_interrupted". Completed results are kept.
    Process start and safe cleanup can exceed the budget slightly.

    The snapshot holds detached copies without error text, raw output or
    analysis fields. Programming errors are never caught.
    """
    ping_targets, address_hostnames = _validate_snapshot_request(
        ping_targets, address_hostnames, dns_hostname,
        (include_routing, include_interfaces, include_listening_sockets,
         include_dns_query, include_dns_latency, include_system_info, include_local_addresses,
         include_dns_configuration, include_interface_statistics),
    )
    _validate_time_budget(time_budget)

    snapshot_id = _new_snapshot_id()
    started_at = _utc_now()
    start = _monotonic()
    # One deadline for the whole request, local to this call.
    deadline = None
    if time_budget is not None:
        deadline = start + time_budget
    linux = _is_linux()

    local_system_info = None
    if include_system_info:
        if _deadline_passed(deadline):
            local_system_info = SystemInfo(issues=(SystemInfoIssue("system", "time_budget_exhausted"),))
        else:
            # Bounded local file reads; they are not interrupted once started.
            local_system_info = get_system_info()

    routing = _collect(
        "routing", "routing", None, include_routing, linux,
        get_routing_snapshot, _interpret_routing, deadline,
    )
    interfaces = _collect(
        "interfaces", "interfaces", None, include_interfaces, linux,
        get_network_interfaces, _interpret_interfaces, deadline,
    )
    listening_sockets = _collect(
        "listening_sockets", "listening_sockets", None, include_listening_sockets, linux,
        get_listening_ports, _interpret_sockets, deadline,
    )
    local_addresses = _collect(
        "local_addresses", "local_addresses", None, include_local_addresses, linux,
        get_local_ip_configuration, _interpret_local_addresses,
        deadline,
    )
    dns_configuration = _collect(
        "dns_configuration", "dns_configuration", None, include_dns_configuration, linux,
        get_dns_configuration, _interpret_dns_configuration,
        deadline,
    )
    interface_statistics = _collect(
        "interface_statistics", "interface_statistics", None, include_interface_statistics, linux,
        get_interface_statistics, _interpret_interface_statistics,
        deadline,
    )
    ping_results = []
    for alias in ping_targets:
        result = _collect(
            f"ping.{alias}", "ping", alias, True, linux,
            run_ping_diagnostic, _interpret_ping, deadline, arguments=(alias,),
        )
        ping_results.append(result)
    pings = tuple(ping_results)
    dns_query = _collect(
        "dns.query", "dns.query", dns_hostname, include_dns_query, linux,
        dns.dns_query, _interpret_dns_query, deadline, arguments=(dns_hostname,),
    )
    dns_latency = _collect(
        "dns.latency", "dns.latency", dns_hostname, include_dns_latency, linux,
        dns.dns_latency, _interpret_dns_latency, deadline, arguments=(dns_hostname,),
    )
    address_results = []
    for hostname in address_hostnames:
        result = _collect(
            f"dns.addresses:{hostname}", "dns.addresses", hostname, True, linux,
            dns.lookup_addresses, _interpret_dns_addresses, deadline, arguments=(hostname,),
        )
        address_results.append(result)
    dns_addresses = tuple(address_results)

    finished_at = _utc_now()
    duration_seconds = _monotonic() - start

    results = [
        routing, interfaces, listening_sockets, local_addresses, dns_configuration, interface_statistics,
        *pings, dns_query, dns_latency, *dns_addresses,
    ]
    return DiagnosticSnapshot(
        schema_version=1, snapshot_id=snapshot_id, started_at=started_at,
        finished_at=finished_at, duration_seconds=duration_seconds,
        routing=routing, interfaces=interfaces, listening_sockets=listening_sockets,
        pings=pings, dns_query=dns_query, dns_latency=dns_latency, dns_addresses=dns_addresses,
        system_info=local_system_info,
        time_budget_seconds=time_budget,
        time_budget_exhausted=_budget_was_exhausted(results, local_system_info),
        local_addresses=local_addresses,
        dns_configuration=dns_configuration,
        interface_statistics=interface_statistics,
    )
