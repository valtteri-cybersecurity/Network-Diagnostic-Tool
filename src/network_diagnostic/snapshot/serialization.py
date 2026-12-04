"""Convert a DiagnosticSnapshot to JSON-compatible primitive containers.

snapshot_to_dict() returns fresh dict, list, str, int, float, bool and None
values only. It does not import json, write files, log or deserialize.

Export schemas:

- Schema 1 (the default) keeps the original public structure, the original
  seven statuses and the original nine issue codes. Structured codes are
  projected to their schema 1 codes (V1_ISSUE_CODES). Schema 1 cannot express
  independent address families: a partial or failed address lookup is
  exported as a failure of the whole lookup with value null, using the status
  and code of the first failed family. The addresses of a completed family
  are then not exported in schema 1.
- Schema 2 is requested explicitly with schema_version=2. It has the same
  structure, plus structured issue codes, issue fields "ipv4"/"ipv6" for the
  address families, the PARTIAL status for address lookups and a dns_addresses
  value with separate "ipv4" and "ipv6" family objects (status, addresses,
  error_code). A completed empty family has "addresses": []; a failed family
  has "addresses": null.
- Time budget (phase 14C.3): schema 2 adds a top-level "time_budget" object
  with "requested_seconds" and "exhausted"; the internal monotonic deadline is
  never exported. Schema 1 does not export it: a requested operation that was
  not started is exported as UNAVAILABLE with dependency_unavailable, and a
  command stopped by the budget as command_timeout.
- Local IP configuration (phase 14C.4): schema 2 adds a top-level
  "local_addresses" result (null in snapshots built without it). Schema 1
  does not export it.
- DNS configuration (phase 14C.5): schema 2 adds a top-level
  "dns_configuration" result (null in snapshots built without it). Schema 1
  does not export it. The whole resolv.conf text is never exported.
- Interface statistics (phase 14C.6): schema 2 adds a top-level
  "interface_statistics" result (null in snapshots built without it). Its
  traffic counters are decimal strings, because unsigned 64-bit counters can
  exceed the JSON safe integer range; missing or invalid counters are null.
  Schema 1 does not export it.
- Any other requested schema version raises ValueError.

Export decisions:

- D1: RoutingSnapshot.routes (raw `ip route` lines) is intentionally omitted.
  The hostname, interface, IPv4 address and gateway are exported instead.
- D2: Every exported field is named in an explicit per-model allowlist. Legacy
  error text, raw command output, analysis text and the derived
  packet_loss_status are never exported, and an issue message is always taken
  from the controlled COLLECTION_ISSUE_MESSAGES table.
- D3: Text containing control characters is rejected by validation (a
  ValueError), never cleaned or escaped silently.

Limits of the output:

- The data is not anonymized. IP addresses, hostnames, interface and connection
  names (such as SSIDs), socket addresses, local interface addresses, DNS
  servers and search domains (often internal names) are sensitive.
- JSON escaping is not HTML, GUI, terminal or log escaping. Consumers must
  escape the text for their own output context.
- Integers beyond 2**53 - 1 and non-finite floats are rejected, never
  truncated, so json.dumps(..., allow_nan=False) works for every valid snapshot.
"""

import math
from datetime import datetime
from enum import Enum

from network_diagnostic.common.models import ExecutionStatus
from network_diagnostic.diagnostics.interfaces.models import MAX_COUNTER_VALUE
from network_diagnostic.snapshot.models import DiagnosticSnapshot, _capture_snapshot
from network_diagnostic.snapshot.status import COLLECTION_ISSUE_MESSAGES, CollectionStatus

_MAX_SAFE_INTEGER = 2**53 - 1
SUPPORTED_SCHEMA_VERSIONS = (1, 2)


# Schema 1 code of every issue code. The original codes map to themselves.
V1_ISSUE_CODES = {
    "not_requested": "not_requested",
    "unsupported_platform": "unsupported_platform",
    "command_unavailable": "command_unavailable",
    "command_timeout": "command_timeout",
    "command_failed": "command_failed",
    "parsing_failed": "parsing_failed",
    "measurement_failed": "measurement_failed",
    "dependency_unavailable": "dependency_unavailable",
    "invalid_result": "invalid_result",
    "command_not_found": "command_unavailable",
    "command_untrusted": "command_unavailable",
    "command_permission_denied": "command_failed",
    "command_start_failed": "command_failed",
    "command_incomplete_output": "command_failed",
    "command_output_limit_exceeded": "command_failed",
    "command_execution_failed": "command_failed",
    "dns_no_response": "measurement_failed",
    "unsupported_operation": "measurement_failed",
    # Time budget (phase 14C.3). A command stopped by the budget did time out.
    # Schema 1 has no status for "requested but not started"; such a result is
    # exported as UNAVAILABLE with dependency_unavailable (a required resource,
    # the time budget, was not available), never as completed or not requested.
    "time_budget_interrupted": "command_timeout",
    "time_budget_exhausted": "dependency_unavailable",
    # File codes (phase 14C.5). Only the DNS configuration section uses them,
    # and schema 1 does not export it; the mapping keeps the table complete.
    "file_missing": "dependency_unavailable",
    "file_permission_denied": "measurement_failed",
    "file_unsafe": "measurement_failed",
    "file_too_large": "measurement_failed",
    "file_invalid_encoding": "parsing_failed",
    "file_read_failed": "measurement_failed",
}


# Issue codes that schema 1 allows for each status.
_V1_FAILURE_CODES = ("command_failed", "parsing_failed", "measurement_failed", "invalid_result")
_V1_STATUS_ISSUE_CODES = {
    CollectionStatus.COMPLETED: (),
    CollectionStatus.PARTIAL: _V1_FAILURE_CODES + (
        "command_timeout", "command_unavailable", "dependency_unavailable",
    ),
    CollectionStatus.FAILED: _V1_FAILURE_CODES,
    CollectionStatus.TIMEOUT: ("command_timeout",),
    CollectionStatus.UNAVAILABLE: ("command_unavailable", "dependency_unavailable"),
    CollectionStatus.UNSUPPORTED: ("unsupported_platform",),
    CollectionStatus.NOT_COLLECTED: ("not_requested",),
}


def _str(value, optional=True):
    if value is None and optional:
        return None
    if type(value) is not str:
        raise ValueError("exported text must be a string")
    return value


def _bool(value):
    if value is None:
        return None
    if type(value) is not bool:
        raise ValueError("exported flag must be a bool")
    return value


def _int(value):
    if value is None:
        return None
    if type(value) is not int or abs(value) > _MAX_SAFE_INTEGER:
        raise ValueError("exported integer must be an int within the JSON safe range")
    return value


def _number(value):
    """Accept an int within the safe range or a finite float."""
    if value is None:
        return None
    if type(value) is int:
        return _int(value)
    if type(value) is not float or not math.isfinite(value):
        raise ValueError("exported number must be a finite float or a safe int")
    return value


def _enum(value):
    if not isinstance(value, Enum):
        raise ValueError("exported status must be an enum")
    return _str(value.value, optional=False)


def _time(value):
    if not isinstance(value, datetime):
        raise ValueError("exported timestamp must be a datetime")
    return _str(value.isoformat(), optional=False)


def _text_list(values):
    if type(values) not in (list, tuple):
        raise ValueError("exported addresses must be a list")
    texts = []
    for item in values:
        texts.append(_str(item, optional=False))
    return texts


def _routing(value):
    return {
        "hostname": _str(value.hostname),
        "interface": _str(value.interface),
        "ip_address": _str(value.ip_address),
        "gateway": _str(value.gateway),
    }


def _interface(item):
    return {
        "device": _str(item.device),
        "interface_type": _str(item.interface_type),
        "state": _str(item.state),
        "connection": _str(item.connection),
    }


def _socket(item):
    return {
        "protocol": _str(item.protocol),
        "state": _str(item.state),
        "local_address": _str(item.local_address),
        "local_port": _str(item.local_port),
        "peer_address": _str(item.peer_address),
        "peer_port": _str(item.peer_port),
    }


def _ping(value, schema_version):
    data = {
        "target": _str(value.target, optional=False),
        "execution_status": _enum(value.execution_status),
        "packets_sent": _int(value.packets_sent),
        "packets_received": _int(value.packets_received),
        "packet_loss_percent": _number(value.packet_loss_percent),
        "min_rtt_ms": _number(value.min_rtt_ms),
        "avg_rtt_ms": _number(value.avg_rtt_ms),
        "max_rtt_ms": _number(value.max_rtt_ms),
        "mdev_ms": _number(value.mdev_ms),
        "reachable": _bool(value.reachable),
        "icmp_errors": _int(value.icmp_errors),
    }
    if schema_version == 2 and value.address_family is not None:
        data["address_family"] = _int(value.address_family)
    return data


def _dns_query(value):
    return {
        "hostname": _str(value.hostname, optional=False),
        "execution_status": _enum(value.execution_status),
        "resolved": _bool(value.resolved),
        "ip_address": _str(value.ip_address),
    }


def _dns_latency(value):
    return {
        "hostname": _str(value.hostname, optional=False),
        "execution_status": _enum(value.execution_status),
        "dns_status": _str(value.dns_status),
        "resolved": _bool(value.resolved),
        "dns_latency_ms": _number(value.dns_latency_ms),
        "answer_count": _int(value.answer_count),
    }


def _dns_addresses(value):
    return {
        "hostname": _str(value.hostname, optional=False),
        "execution_status": _enum(value.execution_status),
        "ipv4_addresses": _text_list(value.ipv4_addresses),
        "ipv6_addresses": _text_list(value.ipv6_addresses),
    }


def _address_family_v2(family, legacy_addresses):
    """Schema 2 family object.

    A value without family details is a legacy whole-lookup result. Model
    validation allows it only for a COMPLETED value, so its legacy list is the
    completed family observation.
    """
    if family is None:
        return {
            "status": ExecutionStatus.COMPLETED.value,
            "addresses": _text_list(legacy_addresses),
            "error_code": None,
        }
    addresses = None
    if family.addresses is not None:
        addresses = _text_list(family.addresses)
    return {
        "status": _enum(family.execution_status),
        "addresses": addresses,
        "error_code": _str(family.error_code),
    }


def _dns_addresses_v2(value):
    return {
        "hostname": _str(value.hostname, optional=False),
        "ipv4": _address_family_v2(value.ipv4, value.ipv4_addresses),
        "ipv6": _address_family_v2(value.ipv6, value.ipv6_addresses),
    }


def _issue(code, field):
    code = _str(code, optional=False)
    return {
        "code": code,
        "message": COLLECTION_ISSUE_MESSAGES[code],
        "field": _str(field),
    }


def _local_address(item):
    return {
        "family": _int(item.family),
        "address": _str(item.address, optional=False),
        "prefix_length": _int(item.prefix_length),
        "scope": _str(item.scope),
        "flags": _text_list(item.flags),
    }


def _local_interface(item):
    addresses = []
    for address in item.addresses:
        addresses.append(_local_address(address))
    return {
        "interface_index": _int(item.interface_index),
        "interface_name": _str(item.interface_name, optional=False),
        "addresses": addresses,
        "rejected_address_count": _int(item.rejected_address_count),
        "unrecognized_address_count": _int(item.unrecognized_address_count),
    }


def _local_addresses(value):
    interfaces = []
    for item in value.interfaces:
        interfaces.append(_local_interface(item))
    return {
        "interfaces": interfaces,
        "rejected_interface_count": _int(value.rejected_interface_count),
    }


def _dns_configuration(value):
    link_servers = None
    if value.link_servers is not None:
        link_servers = []
        for link in value.link_servers:
            link_servers.append({
                "interface_index": _int(link.interface_index),
                "interface_name": _str(link.interface_name, optional=False),
                "servers": _text_list(link.servers),
            })
    global_servers = None
    if value.global_servers is not None:
        global_servers = _text_list(value.global_servers)
    return {
        "resolv_conf_source": _str(value.resolv_conf_source, optional=False),
        "nameservers": _text_list(value.nameservers),
        "search_domains": _text_list(value.search_domains),
        "rejected_nameserver_count": _int(value.rejected_nameserver_count),
        "rejected_search_count": _int(value.rejected_search_count),
        "global_servers": global_servers,
        "link_servers": link_servers,
        "unsupported_server_count": _int(value.unsupported_server_count),
    }


def _counter_text(value):
    """A 64-bit counter as a decimal string, or None."""
    if value is None:
        return None
    if type(value) is not int or value < 0 or value > MAX_COUNTER_VALUE:
        raise ValueError("exported counter must be an unsigned 64-bit integer")
    return str(value)


def _traffic_counters(counters):
    if counters is None:
        return None
    return {
        "bytes": _counter_text(counters.bytes),
        "packets": _counter_text(counters.packets),
        "errors": _counter_text(counters.errors),
        "dropped": _counter_text(counters.dropped),
    }


def _interface_statistics(value):
    interfaces = []
    for item in value.interfaces:
        interfaces.append({
            "interface_index": _int(item.interface_index),
            "interface_name": _str(item.interface_name, optional=False),
            "mtu": _int(item.mtu),
            "operational_state": _str(item.operational_state),
            "administrative_up": _bool(item.administrative_up),
            "lower_up": _bool(item.lower_up),
            "rx": _traffic_counters(item.rx),
            "tx": _traffic_counters(item.tx),
            "statistics_source": _str(item.statistics_source),
            "invalid_field_count": _int(item.invalid_field_count),
        })
    return {
        "interfaces": interfaces,
        "rejected_interface_count": _int(value.rejected_interface_count),
    }


def _value(result, schema_version):
    value = result.value
    if value is None:
        return None
    operation_id = result.operation_id
    if operation_id == "routing":
        return _routing(value)
    if operation_id == "interfaces":
        interfaces = []
        for item in value:
            interfaces.append(_interface(item))
        return interfaces
    if operation_id == "listening_sockets":
        sockets = []
        for item in value:
            sockets.append(_socket(item))
        return sockets
    if operation_id == "local_addresses":
        return _local_addresses(value)
    if operation_id == "dns_configuration":
        return _dns_configuration(value)
    if operation_id == "interface_statistics":
        return _interface_statistics(value)
    if operation_id.startswith("ping."):
        return _ping(value, schema_version)
    if operation_id == "dns.query":
        return _dns_query(value)
    if operation_id == "dns.latency":
        return _dns_latency(value)
    if schema_version == 2:
        return _dns_addresses_v2(value)
    return _dns_addresses(value)


def _v1_code(code):
    if code not in V1_ISSUE_CODES:
        raise ValueError("issue code has no export schema 1 mapping")
    return V1_ISSUE_CODES[code]


def _v1_status_for_code(code):
    if code == "command_timeout":
        return CollectionStatus.TIMEOUT
    if code in _V1_STATUS_ISSUE_CODES[CollectionStatus.UNAVAILABLE]:
        return CollectionStatus.UNAVAILABLE
    return CollectionStatus.FAILED


def _v1_projection(result):
    """Return the schema 1 status, value and (code, field) issues of a result."""
    family_issues = []
    for issue in result.issues:
        if issue.field in ("ipv4", "ipv6"):
            family_issues.append(issue)
    if family_issues:
        # Schema 1 has no family results: report the first failed family as a
        # failure of the whole lookup, as the original all-or-nothing lookup did.
        code = _v1_code(family_issues[0].code)
        return _v1_status_for_code(code), None, [(code, None)]

    status = result.status
    projected = []
    for issue in result.issues:
        projected.append((_v1_code(issue.code), issue.field))

    all_allowed = True
    for code, field in projected:
        if code not in _V1_STATUS_ISSUE_CODES[status]:
            all_allowed = False
    if not all_allowed:
        if status is CollectionStatus.NOT_COLLECTED:
            # Requested, but not started because the time budget ran out.
            status = CollectionStatus.UNAVAILABLE
        elif status in (CollectionStatus.TIMEOUT, CollectionStatus.UNAVAILABLE):
            # Mixed causes (for example a timed-out part and a part that was
            # not started) are a failure in schema 1. These results were
            # attempted, so they have the timing that FAILED requires.
            status = CollectionStatus.FAILED

    issues = []
    for code, field in projected:
        if code not in _V1_STATUS_ISSUE_CODES[status]:
            # FAILED and PARTIAL both allow measurement_failed in schema 1.
            code = "measurement_failed"
        if (code, field) not in issues:
            issues.append((code, field))
    return status, result.value, issues


def _result(result, schema_version):
    status = result.status
    issues = []
    for issue in result.issues:
        issues.append((issue.code, issue.field))
    value = _value(result, schema_version)
    if schema_version == 1:
        status, projected_value, issues = _v1_projection(result)
        if projected_value is None:
            value = None

    exported_issues = []
    for code, field in issues:
        exported_issues.append(_issue(code, field))
    started_at = None
    if result.started_at is not None:
        started_at = _time(result.started_at)
    finished_at = None
    if result.finished_at is not None:
        finished_at = _time(result.finished_at)
    return {
        "operation_id": _str(result.operation_id, optional=False),
        "source": _str(result.source, optional=False),
        "target": _str(result.target),
        "status": _enum(status),
        "value": value,
        "issues": exported_issues,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": _number(result.duration_seconds),
    }


def snapshot_to_dict(snapshot: DiagnosticSnapshot, schema_version: int = 1) -> dict:
    """Return the snapshot as new primitive containers in the requested schema.

    schema_version 1 (the default) keeps the original export contract;
    schema_version 2 adds structured issue codes and independent address
    families. Raises ValueError for any other schema version and when the
    snapshot or any nested value is invalid. Validates and projects a bounded,
    detached copy. Synchronize concurrent writes if capture must be atomic.
    """
    if type(schema_version) is not int or schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError("unsupported export schema version")
    snapshot = _capture_snapshot(snapshot)

    pings = []
    for result in snapshot.pings:
        pings.append(_result(result, schema_version))
    dns_addresses = []
    for result in snapshot.dns_addresses:
        dns_addresses.append(_result(result, schema_version))
    data = {
        "schema_version": schema_version,
        "snapshot_id": _str(snapshot.snapshot_id, optional=False),
        "started_at": _time(snapshot.started_at),
        "finished_at": _time(snapshot.finished_at),
        "duration_seconds": _number(snapshot.duration_seconds),
        "routing": _result(snapshot.routing, schema_version),
        "interfaces": _result(snapshot.interfaces, schema_version),
        "listening_sockets": _result(snapshot.listening_sockets, schema_version),
        "pings": pings,
        "dns_query": _result(snapshot.dns_query, schema_version),
        "dns_latency": _result(snapshot.dns_latency, schema_version),
        "dns_addresses": dns_addresses,
    }
    if schema_version == 2:
        # The monotonic deadline is internal and never exported.
        data["time_budget"] = {
            "requested_seconds": _number(snapshot.time_budget_seconds),
            "exhausted": _bool(snapshot.time_budget_exhausted),
        }
        data["local_addresses"] = None
        if snapshot.local_addresses is not None:
            data["local_addresses"] = _result(snapshot.local_addresses, schema_version)
        data["dns_configuration"] = None
        if snapshot.dns_configuration is not None:
            data["dns_configuration"] = _result(snapshot.dns_configuration, schema_version)
        data["interface_statistics"] = None
        if snapshot.interface_statistics is not None:
            data["interface_statistics"] = _result(snapshot.interface_statistics, schema_version)
    return data
