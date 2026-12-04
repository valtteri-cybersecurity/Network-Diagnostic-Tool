"""Evidence built from the real observations of a diagnostic snapshot.

Every builder takes one existing snapshot result and returns a tuple of
Evidence with direct field references; there is no generic field path lookup.

- The first items describe the collection: "collection_status" and one
  "issue_code" (or "<issue field>.issue_code") per controlled issue.
- Value evidence is built only from a usable (COMPLETED or PARTIAL) result
  and, in a PARTIAL result, only from parts that did not fail.
- A value of None means that the observation is missing; it is never
  replaced by 0, False or "". Zero, False and empty lists are observations.

Evidence operation_id is the snapshot operation_id, except that address
lookups use "dns.addresses" with the hostname as the target (like dns.query
and dns.latency), because the full operation_id can exceed the identifier
length. Routing evidence has the target "ipv4": the routing collection reads
only the IPv4 main table.

Privacy: the hostname, the NetworkManager connection name (which can be an
SSID) and resolver search domains are not turned into evidence.
"""

from network_diagnostic.common.exceptions import ValidationError
from network_diagnostic.common.validation import validate_interface_name
from network_diagnostic.diagnostic_analysis.context import has_default_route, is_field_usable, is_usable
from network_diagnostic.diagnostic_analysis.models import MAX_TARGET_LENGTH, MAX_TEXT_LENGTH, Evidence
from network_diagnostic.diagnostic_analysis.route_observations import ipv4_default_routes
from network_diagnostic.diagnostics.system.models import SystemInfo

ADDRESS_LOOKUP_OPERATION = "dns.addresses"
ROUTING_TARGET = "ipv4"
SYSTEM_INFO_OPERATION = "system_info"
SNAPSHOT_OPERATION = "snapshot"


def _operation_of(result) -> str:
    if result.operation_id.startswith(ADDRESS_LOOKUP_OPERATION + ":"):
        return ADDRESS_LOOKUP_OPERATION
    return result.operation_id


def collection_evidence(result) -> tuple:
    """The collection status and the controlled issue codes of one result."""
    operation_id = _operation_of(result)
    items = [Evidence(operation_id, "collection_status", result.status.value, result.target)]
    for issue in result.issues:
        field = "issue_code"
        if issue.field is not None:
            field = issue.field + ".issue_code"
        items.append(Evidence(operation_id, field, issue.code, result.target))
    return tuple(items)


def _start(result) -> list:
    return list(collection_evidence(result))


def ping_evidence(result) -> tuple:
    """Packet counts, loss and round-trip times of one ping target.

    A completed measurement with 100 % loss is evidence of loss; a ping that
    could not run has only collection evidence and no loss value.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    operation_id = result.operation_id
    target = result.target
    value = result.value
    items.append(Evidence(operation_id, "packets_sent", value.packets_sent, target, "packets"))
    items.append(Evidence(operation_id, "packets_received", value.packets_received, target, "packets"))
    items.append(Evidence(operation_id, "packet_loss_percent", value.packet_loss_percent, target, "%"))
    items.append(Evidence(operation_id, "packet_loss_status", value.packet_loss_status.value, target))
    items.append(Evidence(operation_id, "reachable", value.reachable, target))
    items.append(Evidence(operation_id, "min_rtt_ms", value.min_rtt_ms, target, "ms"))
    items.append(Evidence(operation_id, "avg_rtt_ms", value.avg_rtt_ms, target, "ms"))
    items.append(Evidence(operation_id, "max_rtt_ms", value.max_rtt_ms, target, "ms"))
    items.append(Evidence(operation_id, "mdev_ms", value.mdev_ms, target, "ms"))
    if value.address_family is not None:
        items.append(Evidence(operation_id, "address_family", value.address_family, target))
    items.append(Evidence(operation_id, "icmp_errors", value.icmp_errors, target))
    return tuple(items)


def dns_query_evidence(result) -> tuple:
    """System resolver (getent) result for one hostname.

    resolved False means "not resolved", not NXDOMAIN, and says nothing
    about which DNS server, if any, was asked.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    target = result.target
    items.append(Evidence("dns.query", "resolved", result.value.resolved, target))
    items.append(Evidence("dns.query", "ip_address", result.value.ip_address, target))
    return tuple(items)


def dns_latency_evidence(result) -> tuple:
    """DNS response status, answer count and latency (dig) for one hostname."""
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    target = result.target
    value = result.value
    items.append(Evidence("dns.latency", "dns_status", value.dns_status, target))
    items.append(Evidence("dns.latency", "resolved", value.resolved, target))
    items.append(Evidence("dns.latency", "answer_count", value.answer_count, target))
    items.append(Evidence("dns.latency", "dns_latency_ms", value.dns_latency_ms, target, "ms"))
    return tuple(items)


def _family_evidence(items, hostname, name, family) -> None:
    """Evidence of one address family; a family that was not looked up adds nothing."""
    if family is None:
        return
    items.append(Evidence(ADDRESS_LOOKUP_OPERATION, name + ".execution_status", family.execution_status.value, hostname))
    if family.addresses is None:
        return
    items.append(Evidence(ADDRESS_LOOKUP_OPERATION, name + ".address_count", len(family.addresses), hostname))
    seen = set()
    for address in family.addresses:
        if address not in seen:
            seen.add(address)
            items.append(Evidence(ADDRESS_LOOKUP_OPERATION, name + ".address", address, hostname))


def address_lookup_evidence(result) -> tuple:
    """IPv4 and IPv6 addresses of one hostname, kept apart per family.

    An empty address list is an observation (address_count 0), not a failure;
    a family that did not complete has its execution status and no addresses.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    hostname = result.target
    _family_evidence(items, hostname, "ipv4", result.value.ipv4)
    _family_evidence(items, hostname, "ipv6", result.value.ipv6)
    return tuple(items)


def routing_evidence(result) -> tuple:
    """Default route details of the IPv4 main routing table.

    route_count 0 is a routing table that was read and is empty. default_route
    is True or False only when it is known. A gateway of None next to a
    default route is an observed route without a gateway, not a failure.
    Failed parts have only their issue evidence.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    value = result.value
    if is_field_usable(result, "routes") and value.routes is not None:
        items.append(Evidence("routing", "route_count", len(value.routes), ROUTING_TARGET))
    default_route = has_default_route(result)
    if default_route is not None:
        items.append(Evidence("routing", "default_route", default_route, ROUTING_TARGET))
    if is_field_usable(result, "interface"):
        items.append(Evidence("routing", "interface", value.interface, ROUTING_TARGET))
    if is_field_usable(result, "ip_address"):
        items.append(Evidence("routing", "ip_address", value.ip_address, ROUTING_TARGET))
    if is_field_usable(result, "gateway"):
        items.append(Evidence("routing", "gateway", value.gateway, ROUTING_TARGET))
    return tuple(items)


def default_route_evidence(route) -> tuple:
    """Fields from one recognized default-route row; the line number is one-based."""
    target = ROUTING_TARGET + ".default." + str(route.line_number)
    return (
        Evidence("routing", "route_type", route.route_type, target),
        Evidence("routing", "interface", route.interface, target),
        Evidence("routing", "gateway", route.gateway, target),
        Evidence("routing", "gateway_family", route.gateway_family, target),
        Evidence("routing", "metric", route.metric, target),
        Evidence("routing", "onlink", route.onlink, target),
        Evidence("routing", "linkdown", route.linkdown, target),
        Evidence("routing", "dead", route.dead, target),
    )


def default_route_counts_evidence(routes) -> tuple:
    """The number of recognized routes and whether the count is complete."""
    return (
        Evidence("routing", "recognized_unicast_default_count", len(routes.unicast), ROUTING_TARGET),
        Evidence("routing", "recognized_special_default_count", len(routes.special), ROUTING_TARGET),
        Evidence("routing", "default_route_inventory_complete", routes.complete, ROUTING_TARGET),
    )


def ipv4_default_routes_evidence(result) -> tuple:
    routes = ipv4_default_routes(result)
    if routes is None:
        return ()
    items = list(default_route_counts_evidence(routes))
    for route in routes.unicast + routes.special:
        items.extend(default_route_evidence(route))
    return tuple(items)


def _is_interface_name(value) -> bool:
    if value is None:
        return False
    try:
        validate_interface_name(value)
    except ValidationError:
        return False
    return True


def _bounded_text(value):
    """The text, or None when it is longer than evidence can hold.

    Snapshot validation does not bound every reported text; an overlong value
    is recorded as missing instead of failing the whole analysis.
    """
    if type(value) is str and len(value) > MAX_TEXT_LENGTH:
        return None
    return value


def interfaces_evidence(result) -> tuple:
    """Device type and state that NetworkManager reports, per device.

    The state is NetworkManager's view, not the kernel link state. Devices
    without a valid interface name cannot be targeted and are only counted.
    An unavailable result (for example no nmcli) is not an interface failure.
    A type or state longer than MAX_TEXT_LENGTH is missing (None) evidence.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    unnamed_count = 0
    for device in result.value:
        if not _is_interface_name(device.device):
            unnamed_count += 1
            continue
        items.append(Evidence("interfaces", "interface_type", _bounded_text(device.interface_type), device.device))
        items.append(Evidence("interfaces", "state", _bounded_text(device.state), device.device))
    items.append(Evidence("interfaces", "device_count", len(result.value)))
    items.append(Evidence("interfaces", "unnamed_device_count", unnamed_count))
    return tuple(items)


def socket_target(socket):
    """The target protocol:address:port of a listening socket, or None when it cannot be built.

    A protocol that contains ":" has no unambiguous target and gives None.
    """
    if socket.protocol is None or socket.local_address is None or socket.local_port is None:
        return None
    # The target joins protocol, address and port with ":". A protocol without ":" and
    # a port without ":" (snapshot validation allows only digits or *) make the joined
    # target unambiguous, so two different sockets cannot share a target, for example
    # ("tcp:1", "::", "22") and ("tcp", "1::", "22").
    if ":" in socket.protocol:
        return None
    target = socket.protocol + ":" + socket.local_address + ":" + socket.local_port
    if len(target) > MAX_TARGET_LENGTH:
        return None
    return target


def sockets_evidence(result) -> tuple:
    """Listening sockets; a listening socket does not prove external reachability.

    Every targeted socket has its protocol, local address and local port as
    reported by ss (an address may be "*", IPv4, bracketed IPv6 or carry a
    %scope; the port may be "*"), followed by its state. Two sockets with the
    same protocol, address and port share one target.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    untargeted_count = 0
    for socket in result.value:
        target = socket_target(socket)
        if target is None:
            untargeted_count += 1
            continue
        items.append(Evidence("listening_sockets", "protocol", socket.protocol, target))
        items.append(Evidence("listening_sockets", "local_address", socket.local_address, target))
        items.append(Evidence("listening_sockets", "local_port", socket.local_port, target))
        items.append(Evidence("listening_sockets", "state", _bounded_text(socket.state), target))
    items.append(Evidence("listening_sockets", "socket_count", len(result.value)))
    items.append(Evidence("listening_sockets", "untargeted_socket_count", untargeted_count))
    return tuple(items)


def local_address_evidence(interface_name, address) -> tuple:
    """One address with its scope in the field name and its reported flags."""
    family = "ipv4"
    if address.family == 6:
        family = "ipv6"
    field = family + ".address"
    if address.scope is not None:
        field = family + "." + address.scope + "_address"
    text = address.address + "/" + str(address.prefix_length)
    items = [Evidence("local_addresses", field, text, interface_name)]
    for flag in address.flags:
        items.append(Evidence("local_addresses", family + ".address_flag." + flag, text, interface_name))
    return tuple(items)


def local_addresses_evidence(result) -> tuple:
    """Addresses of every interface, per interface and address family.

    Address evidence is "<ipv4|ipv6>.<scope>_address" (or ".address" without
    a reported scope) with the value "address/prefix". Reported flags use
    "<ipv4|ipv6>.address_flag.<flag>" with that same address/prefix value.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    for interface in result.value.interfaces:
        name = interface.interface_name
        ipv4_count = 0
        ipv6_count = 0
        for address in interface.addresses:
            if address.family == 6:
                ipv6_count += 1
            else:
                ipv4_count += 1
            items.extend(local_address_evidence(name, address))
        items.append(Evidence("local_addresses", "ipv4.address_count", ipv4_count, name))
        items.append(Evidence("local_addresses", "ipv6.address_count", ipv6_count, name))
        items.append(Evidence("local_addresses", "rejected_address_count", interface.rejected_address_count, name))
    items.extend(local_interface_inventory_evidence(result))
    return tuple(items)


def local_interface_inventory_evidence(result) -> tuple:
    return (
        Evidence("local_addresses", "interface_count", len(result.value.interfaces)),
        Evidence("local_addresses", "rejected_interface_count", result.value.rejected_interface_count),
    )


def local_interface_presence_evidence(result, interface_name):
    """Whether an independently collected address inventory lists the interface."""
    if not is_usable(result):
        return None
    for interface in result.value.interfaces:
        if interface.interface_name == interface_name:
            return Evidence("local_addresses", "interface_present", True, interface_name)
    if is_field_usable(result, "interfaces"):
        return Evidence("local_addresses", "interface_present", False, interface_name)
    return None


def _server_list_evidence(items, prefix, servers, target) -> None:
    position = 0
    for server in servers:
        position += 1
        items.append(Evidence("dns_configuration", prefix + "." + str(position), server, target))


def dns_configuration_evidence(result) -> tuple:
    """resolv.conf nameservers and, when asked, systemd-resolved servers.

    Configured servers are not the upstream server of any single query.
    resolver server evidence exists only when systemd-resolved was asked and
    answered; it was asked only when resolv.conf is a systemd-resolved file.
    A failed resolvectl part has its issue evidence; its absence otherwise
    means that it was not asked (no systemd-resolved assumed).
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    value = result.value
    items.append(Evidence("dns_configuration", "resolv_conf_source", value.resolv_conf_source))
    items.append(Evidence("dns_configuration", "nameserver_count", len(value.nameservers)))
    _server_list_evidence(items, "nameserver", value.nameservers, None)
    items.append(Evidence("dns_configuration", "rejected_nameserver_count", value.rejected_nameserver_count))
    items.append(Evidence("dns_configuration", "search_domain_count", len(value.search_domains)))
    items.append(Evidence("dns_configuration", "rejected_search_count", value.rejected_search_count))
    if value.global_servers is None:
        return tuple(items)
    items.append(Evidence("dns_configuration", "global_server_count", len(value.global_servers)))
    _server_list_evidence(items, "global_server", value.global_servers, None)
    for link in value.link_servers:
        items.append(Evidence("dns_configuration", "link_server_count", len(link.servers), link.interface_name))
        _server_list_evidence(items, "link_server", link.servers, link.interface_name)
    items.append(Evidence("dns_configuration", "unsupported_server_count", value.unsupported_server_count))
    return tuple(items)


def _counter_evidence(items, direction, counters, name) -> None:
    """Cumulative counters since the last reset; one value does not date the events."""
    if counters is None:
        return
    items.append(Evidence("interface_statistics", direction + ".bytes", counters.bytes, name, "bytes"))
    items.append(Evidence("interface_statistics", direction + ".packets", counters.packets, name, "packets"))
    items.append(Evidence("interface_statistics", direction + ".errors", counters.errors, name, "packets"))
    items.append(Evidence("interface_statistics", direction + ".dropped", counters.dropped, name, "packets"))


def interface_state_evidence(interface) -> tuple:
    """Administrative flag, lower-layer flag and operational state of one interface."""
    name = interface.interface_name
    return (
        Evidence("interface_statistics", "administrative_up", interface.administrative_up, name),
        Evidence("interface_statistics", "lower_up", interface.lower_up, name),
        Evidence("interface_statistics", "operational_state", interface.operational_state, name),
    )


def interface_statistics_evidence(result) -> tuple:
    """Kernel link state and traffic counters of every interface.

    administrative_up, lower_up and operational_state are kept apart and as
    reported: UNKNOWN is not DOWN. A field that was invalid is None and is
    counted in invalid_field_count.
    """
    items = _start(result)
    if not is_usable(result):
        return tuple(items)
    for interface in result.value.interfaces:
        name = interface.interface_name
        items.extend(interface_state_evidence(interface))
        items.append(Evidence("interface_statistics", "mtu", interface.mtu, name, "bytes"))
        items.append(Evidence("interface_statistics", "statistics_source", interface.statistics_source, name))
        _counter_evidence(items, "rx", interface.rx, name)
        _counter_evidence(items, "tx", interface.tx, name)
        items.append(Evidence("interface_statistics", "invalid_field_count", interface.invalid_field_count, name))
    items.append(Evidence("interface_statistics", "interface_count", len(result.value.interfaces)))
    items.append(Evidence("interface_statistics", "rejected_interface_count", result.value.rejected_interface_count))
    return tuple(items)


def system_info_evidence(system_info) -> tuple:
    """Background facts about the running Linux system; empty when not collected.

    They describe the environment only and must not be used to infer whether
    the network works. The hostname is left out.
    """
    if system_info is None:
        return ()
    if type(system_info) is not SystemInfo:
        raise ValueError("system_info must be SystemInfo or None")
    operation_id = SYSTEM_INFO_OPERATION
    items = [
        Evidence(operation_id, "operating_system", system_info.operating_system),
        Evidence(operation_id, "distribution_id", system_info.distribution_id),
        Evidence(operation_id, "distribution_version_id", system_info.distribution_version_id),
        Evidence(operation_id, "kernel_release", system_info.kernel_release),
        Evidence(operation_id, "architecture", system_info.architecture),
    ]
    for issue in system_info.issues:
        items.append(Evidence(operation_id, issue.field + ".issue_code", issue.code))
    return tuple(items)


def snapshot_budget_evidence(snapshot) -> tuple:
    """The shared time budget of the snapshot: its length and whether it ran out.

    time_budget_seconds None means that no budget was set; exhausted False
    with a budget means that every operation that was started could finish
    within it. The flag says nothing about the network speed.
    """
    return (
        Evidence(SNAPSHOT_OPERATION, "time_budget_seconds", snapshot.time_budget_seconds, None, "s"),
        Evidence(SNAPSHOT_OPERATION, "time_budget_exhausted", snapshot.time_budget_exhausted),
    )


def _extend(items, evidence) -> None:
    for item in evidence:
        items.append(item)


def snapshot_evidence(context) -> tuple:
    """All evidence that the builders above produce for the context's snapshot.

    The order follows the collection order of the snapshot. The rule execution
    engine uses it to check that every finding refers to a real observation:
    evidence that is not in this tuple was not built from the snapshot.
    """
    snapshot = context.snapshot
    items = []
    _extend(items, snapshot_budget_evidence(snapshot))
    _extend(items, routing_evidence(snapshot.routing))
    _extend(items, ipv4_default_routes_evidence(snapshot.routing))
    _extend(items, interfaces_evidence(snapshot.interfaces))
    _extend(items, sockets_evidence(snapshot.listening_sockets))
    if snapshot.local_addresses is not None:
        _extend(items, local_addresses_evidence(snapshot.local_addresses))
        if is_field_usable(snapshot.routing, "interface") and snapshot.routing.value.interface is not None:
            presence = local_interface_presence_evidence(snapshot.local_addresses, snapshot.routing.value.interface)
            if presence is not None:
                items.append(presence)
    if snapshot.dns_configuration is not None:
        _extend(items, dns_configuration_evidence(snapshot.dns_configuration))
    if snapshot.interface_statistics is not None:
        _extend(items, interface_statistics_evidence(snapshot.interface_statistics))
    for result in snapshot.pings:
        _extend(items, ping_evidence(result))
    _extend(items, dns_query_evidence(snapshot.dns_query))
    _extend(items, dns_latency_evidence(snapshot.dns_latency))
    for result in snapshot.dns_addresses:
        _extend(items, address_lookup_evidence(result))
    _extend(items, system_info_evidence(snapshot.system_info))
    return tuple(items)
