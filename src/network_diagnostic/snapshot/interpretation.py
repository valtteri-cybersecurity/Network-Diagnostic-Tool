"""Turning diagnostic results into detached snapshot section results."""

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.dns.models import (
    AddressFamilyResult, DnsAddressResult, DnsConfiguration, DnsLatencyResult, DnsQueryResult,
    LinkDnsServers,
)
from network_diagnostic.diagnostics.icmp.models import PingResult
from network_diagnostic.diagnostics.interfaces.models import (
    InterfaceAddresses, InterfaceStatistics, InterfaceStatisticsReport, LocalAddress,
    LocalIpConfiguration, NetworkInterface, TrafficCounters,
)
from network_diagnostic.diagnostics.routing.models import RoutingSnapshot
from network_diagnostic.diagnostics.sockets.models import ListeningPortReport, ListeningSocket
from network_diagnostic.snapshot.models import CollectionIssue
from network_diagnostic.snapshot.status import (
    COLLECTION_ISSUE_MESSAGES, CollectionStatus, FAILURE_ISSUE_CODES, SKIPPED_ISSUE_CODES,
    TIMEOUT_ISSUE_CODES, UNAVAILABLE_ISSUE_CODES,
)

_ROUTING_FIELDS = ("hostname", "interface", "ip_address", "gateway", "routes")
_ROUTING_DEPENDENTS = ("interface", "ip_address", "gateway")


def new_issue(code: str, field=None) -> CollectionIssue:
    return CollectionIssue(code=code, message=COLLECTION_ISSUE_MESSAGES[code], field=field)


def is_failure_code(code) -> bool:
    if type(code) is not str:
        return False
    if code in FAILURE_ISSUE_CODES or code in TIMEOUT_ISSUE_CODES:
        return True
    return code in UNAVAILABLE_ISSUE_CODES or code in SKIPPED_ISSUE_CODES


def failure_status_of(codes) -> CollectionStatus:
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


def execution_outcome(legacy, value_type, detach):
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
    if not is_failure_code(code):
        return None
    return failure_status_of((code,)), None, (new_issue(code),)


def _detach_ping(legacy):
    return PingResult(
        target=legacy.target, execution_status=legacy.execution_status,
        packets_sent=legacy.packets_sent, packets_received=legacy.packets_received,
        packet_loss_percent=legacy.packet_loss_percent, min_rtt_ms=legacy.min_rtt_ms,
        avg_rtt_ms=legacy.avg_rtt_ms, max_rtt_ms=legacy.max_rtt_ms, mdev_ms=legacy.mdev_ms,
        reachable=legacy.reachable, packet_loss_status=legacy.packet_loss_status,
        icmp_errors=legacy.icmp_errors, address_family=legacy.address_family,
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


def interpret_ping(legacy):
    return execution_outcome(legacy, PingResult, _detach_ping)


def interpret_dns_query(legacy):
    return execution_outcome(legacy, DnsQueryResult, _detach_dns_query)


def interpret_dns_latency(legacy):
    return execution_outcome(legacy, DnsLatencyResult, _detach_dns_latency)


def interpret_dns_addresses(legacy):
    if type(legacy) is not DnsAddressResult:
        return None
    if legacy.ipv4 is None and legacy.ipv6 is None:
        # A result without family details: the whole lookup succeeded or failed.
        outcome = execution_outcome(legacy, DnsAddressResult, _detach_dns_addresses)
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
            if not is_failure_code(family.error_code):
                return None
            issues.append(new_issue(family.error_code, name))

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
    return failure_status_of(codes), None, tuple(issues)


def interpret_interfaces(legacy):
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


def interpret_sockets(legacy):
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


def interpret_local_addresses(legacy):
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
        issues.append(new_issue("parsing_failed", "interfaces"))
    if rejected_addresses > 0:
        issues.append(new_issue("parsing_failed", "addresses"))
    if issues and not interfaces:
        return CollectionStatus.FAILED, None, (new_issue("parsing_failed"),)
    if issues:
        return CollectionStatus.PARTIAL, value, tuple(issues)
    return CollectionStatus.COMPLETED, value, ()


def _copy_servers(servers):
    """Return a new list of strings, or None when the value is not a list."""
    if type(servers) is not list:
        return None
    return list(servers)


def interpret_dns_configuration(legacy):
    if type(legacy) is not DnsConfiguration:
        return None

    if legacy.resolv_conf_error_code is not None:
        # Without resolv.conf nothing was observed (resolvectl is not asked).
        code = legacy.resolv_conf_error_code
        if not is_failure_code(code):
            return None
        return failure_status_of((code,)), None, (new_issue(code),)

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
        issues.append(new_issue("parsing_failed", "nameservers"))
    if type(legacy.rejected_search_count) is int and legacy.rejected_search_count > 0:
        issues.append(new_issue("parsing_failed", "search_domains"))
    if legacy.resolver_servers_error_code is not None:
        code = legacy.resolver_servers_error_code
        if not is_failure_code(code):
            return None
        issues.append(new_issue(code, "resolver_servers"))
    elif type(legacy.unsupported_server_count) is int and legacy.unsupported_server_count > 0:
        # The servers are kept, but the list is not complete.
        issues.append(new_issue("parsing_failed", "resolver_servers"))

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


def interpret_interface_statistics(legacy):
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
        issues.append(new_issue("parsing_failed", "interfaces"))
    if invalid_fields > 0:
        issues.append(new_issue("parsing_failed", "fields"))
    # As for local addresses: nothing usable left is FAILED, otherwise PARTIAL.
    if issues and not interfaces:
        return CollectionStatus.FAILED, None, (new_issue("parsing_failed"),)
    if issues:
        return CollectionStatus.PARTIAL, value, tuple(issues)
    return CollectionStatus.COMPLETED, value, ()


def interpret_routing(legacy):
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
        if not is_failure_code(code):
            return None
        issues.append(new_issue(code, name))
        codes.append(code)
    usable = False
    for observation in (value.hostname, value.interface, value.ip_address, value.gateway, value.routes):
        if observation is not None:
            usable = True
            break
    if not usable:
        return failure_status_of(codes), None, tuple(issues)

    # Without the routing table the dependent fields were not attempted.
    if "routes" in legacy.errors:
        for name in _ROUTING_DEPENDENTS:
            issues.append(new_issue("dependency_unavailable", name))
    return CollectionStatus.PARTIAL, value, tuple(issues)
